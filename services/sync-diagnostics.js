// Public aggregate diagnostics only: no names, IDs, codes, or predictions.
function ligaMxDiagnostics(db) {
  const latest = db.prepare("SELECT season_key FROM matches WHERE league='Liga MX' AND external_id LIKE 'espn:%' AND season_key IS NOT NULL ORDER BY kickoff_at DESC LIMIT 1").get();
  if (!latest) return { seasonKey: null, total: 0, phases: [] };
  const matches = db.prepare("SELECT matchday,status FROM matches WHERE league='Liga MX' AND external_id LIKE 'espn:%' AND season_key=?").all(latest.season_key);
  const phases = [
    ['regular', 1, 17], ['quarterfinals', 18, 19], ['semifinals', 20, 21], ['finals', 22, 23],
  ].map(([phase, first, last]) => {
    const fixtures = matches.filter(m => m.matchday >= first && m.matchday <= last);
    const attachments = db.prepare(`
      SELECT COUNT(m.id) AS attached FROM pools p
      LEFT JOIN pool_matches pm ON pm.pool_id=p.id
      LEFT JOIN matches m ON m.id=pm.match_id AND m.league='Liga MX'
        AND m.external_id LIKE 'espn:%' AND m.season_key=? AND m.matchday BETWEEN ? AND ?
      WHERE p.competition_type='liga_mx' AND p.current_season_key=?
      GROUP BY p.id
    `).all(latest.season_key, first, last, latest.season_key).map(row => row.attached);
    return {
      phase, total: fixtures.length,
      scheduled: fixtures.filter(m => m.status === 'scheduled').length,
      live: fixtures.filter(m => m.status === 'live').length,
      finished: fixtures.filter(m => m.status === 'finished').length,
      legs: first === 1 ? undefined : [first, last].map((matchday, index) => ({ leg: index + 1, total: fixtures.filter(m => m.matchday === matchday).length })),
      pools: attachments.length,
      poolsFullyAttached: fixtures.length ? attachments.filter(count => count === fixtures.length).length : 0,
      minAttached: attachments.length ? Math.min(...attachments) : 0,
      maxAttached: attachments.length ? Math.max(...attachments) : 0,
    };
  });
  return { seasonKey: latest.season_key, total: matches.length, phases };
}
module.exports = { ligaMxDiagnostics };
