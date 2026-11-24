// ESPN models each liguilla phase as a season type, not a new tournament.
function canonicalLigaMxSeasonKey(value) {
  return String(value || '').replace(/:(?:torneo-)?(apertura|clausura)(?:---.*)?$/, ':torneo-$1');
}

const POSTSEASON = [
  { phase: 'quarterfinals', pattern: /quarterfinal|cuartos/, first: 18, label: 'Cuartos de final' },
  { phase: 'semifinals', pattern: /semifinal/, first: 20, label: 'Semifinales' },
  { phase: 'finals', pattern: /final/, first: 22, label: 'Final' },
];

function ligaMxRoundMetadata(event, competition, events = []) {
  const description = `${event.season?.slug || ''} ${competition.series?.title || ''}`.toLowerCase();
  const stage = POSTSEASON.find(item => item.pattern.test(description));
  if (!stage) return { matchday: competition.week?.number || null };
  const note = (competition.notes || []).map(item => item.text || item.headline || '').join(' ');
  let leg = Number(competition.leg?.value || note.match(/\b([12])(?:st|nd)?\s+leg\b/i)?.[1]);
  if (![1, 2].includes(leg)) {
    const pairing = item => (item.competitions?.[0]?.competitors || [])
      .map(team => team.team?.id || team.team?.displayName).sort().join('|');
    const pair = events.filter(item => item.season?.year === event.season?.year
      && item.season?.slug === event.season?.slug && pairing(item) === pairing(event))
      .sort((a,b) => new Date(a.date) - new Date(b.date));
    // Only infer from an actual two-match series. Do not invent a leg for
    // an isolated/unpublished fixture or rely on unordered ESPN event IDs.
    if (pair.length === 2) leg = pair.findIndex(item => item.id === event.id) + 1;
  }
  return { matchday: [1, 2].includes(leg) ? stage.first + leg - 1 : null, phase: stage.phase };
}

function ligaMxRoundLabel(matchday) {
  const number = Number(matchday);
  const stage = POSTSEASON.find(item => number === item.first || number === item.first + 1);
  return stage ? `${stage.label} · ${number === stage.first ? 'Ida' : 'Vuelta'}` : `Jornada ${number}`;
}

function ligaMxTournamentComplete(matches) {
  // A completed published schedule is not the same as a completed tournament:
  // semifinal/final participants are only published after the previous phase.
  return matches.some(match => Number(match.matchday) === 23)
    && matches.every(match => match.status === 'finished' && match.home_score !== null && match.away_score !== null);
}

module.exports = { canonicalLigaMxSeasonKey, ligaMxRoundMetadata, ligaMxRoundLabel, ligaMxTournamentComplete };
