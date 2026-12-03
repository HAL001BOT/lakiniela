function normalizeTeamName(name = '') {
  return String(name || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
}

function poolFixtureKey(row) {
  const kickoffMs = Date.parse(row.kickoff_at);
  const hour = Number.isFinite(kickoffMs) ? Math.floor(kickoffMs / 3_600_000) : row.kickoff_at;
  return `${normalizeTeamName(row.home_team)}|${normalizeTeamName(row.away_team)}|${hour}`;
}

function preferPoolFixture(current, candidate) {
  const started = row => row.status === 'live' || row.status === 'finished';
  const scored = row => row.home_score !== null && row.away_score !== null;
  return (!started(current) && started(candidate)) || (!scored(current) && scored(candidate)) || candidate.id < current.id;
}

module.exports = { normalizeTeamName, poolFixtureKey, preferPoolFixture };
