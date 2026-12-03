// Private pages and live scores are never cached.
(() => {
  const panel = document.getElementById('recordatorios');
  const status = panel?.querySelector('[data-push-status]');
  const isAppleMobile = /iPhone|iPad|iPod/.test(navigator.userAgent)
    || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const standalone = navigator.standalone || matchMedia('(display-mode: standalone)').matches;
  const supported = window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;

  async function initialise(registration) {
    const enable = panel.querySelector('[data-push-enable]');
    const test = panel.querySelector('[data-push-test]');
    const disable = panel.querySelector('[data-push-disable]');
    let subscription = await registration.pushManager.getSubscription();
    let enabled = false;
    let busy = false;
    const bytes = Uint8Array.from(atob(panel.dataset.pushKey.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    const api = async (action, body) => {
      const response = await fetch(`/account/push/${action}`, {
        method: 'POST', mode: 'same-origin', credentials: 'same-origin', redirect: 'error',
        headers: { 'Accept': 'application/json', 'Content-Type': 'application/json', 'X-CSRF-Token': panel.dataset.csrf },
        body: JSON.stringify(body),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok || !result.ok) throw { status: response.status, message: result.error };
      return result;
    };
    function render(message) {
      const blocked = Notification.permission === 'denied';
      enable.hidden = enabled;
      enable.disabled = busy || blocked;
      test.hidden = disable.hidden = !enabled;
      test.disabled = busy || blocked;
      disable.disabled = busy;
      status.textContent = message || (blocked ? 'Las notificaciones están bloqueadas. Puedes cambiar el permiso en los ajustes del dispositivo.'
        : enabled ? 'Recordatorios activos en este dispositivo.' : 'Los recordatorios están desactivados en este dispositivo.');
    }
    function action(button, work) {
      button.addEventListener('click', async () => {
        if (busy) return;
        busy = true;
        render('Un momento…');
        let message;
        try { message = await work(); }
        catch (error) { message = typeof error?.status === 'number' && error.message ? error.message
          : Notification.permission === 'denied' ? undefined : 'No se pudo completar la acción. Revisa la conexión y vuelve a intentar.'; }
        finally { busy = false; render(message); }
      });
    }
    if (subscription) enabled = (await api('status', { endpoint: subscription.endpoint })).enabled;
    action(enable, async () => {
      // No prior await or network request before subscribe: iOS requires a direct tap.
      subscription ||= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: bytes });
      await api('subscribe', subscription.toJSON());
      enabled = true;
    });
    action(test, async () => {
      try {
        const result = await api('test', { endpoint: subscription.endpoint });
        if (result.delivery === 'provider_accepted') return 'Proveedor aceptó la prueba. Revisa las notificaciones del dispositivo.';
        return 'No se pudo confirmar que el proveedor aceptara la prueba.';
      } catch (error) {
        if (error.status === 404 || error.status === 410) {
          enabled = false;
          await subscription.unsubscribe().catch(() => {});
          subscription = null;
        }
        throw error;
      }
    });
    action(disable, async () => {
      await api('disable', { endpoint: subscription.endpoint });
      enabled = false;
      await subscription.unsubscribe().catch(() => {});
      subscription = null;
      return 'Recordatorios desactivados en este dispositivo.';
    });
    render();
  }

  if (panel && isAppleMobile && !standalone) {
    status.textContent = 'En iPhone o iPad, usa Compartir → Agregar a pantalla de inicio y abre LaKiniela desde su icono para activar los recordatorios.';
  } else if (panel && !supported) {
    status.textContent = 'Este navegador no permite recordatorios. Usa un navegador compatible y una conexión segura.';
  }
  if ('serviceWorker' in navigator) {
    window.addEventListener('load', async () => {
      let timer;
      try {
        await navigator.serviceWorker.register('/sw.js');
        if (panel && supported && !(isAppleMobile && !standalone)) {
          const timeout = new Promise((_, reject) => { timer = setTimeout(reject, 8000); });
          await initialise(await Promise.race([navigator.serviceWorker.ready, timeout]));
        }
      } catch {
        if (panel && supported && !(isAppleMobile && !standalone)) status.textContent = 'No se pudieron iniciar los recordatorios. Recarga la página para volver a intentar.';
      } finally { clearTimeout(timer); }
    }, { once: true });
  }
})();
