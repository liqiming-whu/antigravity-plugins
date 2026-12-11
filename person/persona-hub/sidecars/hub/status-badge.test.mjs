import assert from 'node:assert/strict';
import test from 'node:test';
import { computePersonaStatusBadge, resolvePersonaBadges } from './status-badge.mjs';

function badgeOn(rule, date) {
  const manifest = {
    statusBadge: {
      default: { text: 'off' },
      schedules: [{ ...rule, text: '{day}/{totalDays} ({startDay}-{endDay})' }],
    },
  };
  return computePersonaStatusBadge(
    'sample-persona',
    'realistic',
    manifest,
    new Date(`${date}T12:00:00Z`),
    'UTC',
  ).text;
}

test('computePersonaStatusBadge evaluates declarative schedules, time zones, and fallbacks', () => {
  const manifest = {
    statusBadge: {
      default: {
        tone: 'sky',
        text: 'Regular mode ({month}/{dayOfMonth})',
        secondaryText: 'Secondary mode ({month}/{dayOfMonth})',
      },
      schedules: [
        {
          month: 3,
          startDay: 20,
          endDay: 20,
          tone: 'amber',
          text: 'Annual reminder on {month}/{dayOfMonth}',
        },
        {
          startDay: 5,
          endDay: 11,
          tone: 'rose',
          text: 'Window day {day}/{totalDays} ({startDay}-{endDay})',
        },
      ],
    },
  };

  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'realistic', manifest, new Date('2026-12-05T10:00:00+08:00'), 'Asia/Shanghai'),
    { tone: 'rose', text: 'Window day 1/7 (5-11)' },
  );
  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'realistic', manifest, new Date('2026-12-11T10:00:00+08:00'), 'Asia/Shanghai'),
    { tone: 'rose', text: 'Window day 7/7 (5-11)' },
  );

  const boundary = new Date('2026-12-04T18:00:00Z');
  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'realistic', manifest, boundary, 'Asia/Shanghai'),
    { tone: 'rose', text: 'Window day 1/7 (5-11)' },
  );
  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'realistic', manifest, boundary, 'UTC'),
    { tone: 'sky', text: 'Regular mode (12/4)' },
  );
  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'secondary', manifest, boundary, 'UTC'),
    { tone: 'sky', text: 'Secondary mode (12/4)' },
  );

  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'realistic', manifest, new Date('2026-03-20T09:00:00+08:00'), 'Asia/Shanghai'),
    { tone: 'amber', text: 'Annual reminder on 3/20' },
  );

  assert.deepEqual(
    computePersonaStatusBadge('sample-persona', 'realistic', {
      statusBadge: {
        default: { tone: 'invalid', text: '' },
        schedules: [{ startDay: 99, endDay: 1, text: 'broken' }],
      },
    }),
    { tone: 'emerald', text: '专属人设状态在线' },
  );
});

test('schedules clamp their end to the actual month length, including a wrapped end', () => {
  const feb = { month: 2, startDay: 27, endDay: 31 };
  assert.equal(badgeOn(feb, '2026-02-28'), '2/2 (27-28)');
  assert.equal(badgeOn(feb, '2026-03-01'), 'off');
  assert.equal(badgeOn(feb, '2028-02-29'), '3/3 (27-29)');

  const janToFeb = { month: 1, startDay: 31, endDay: 30 };
  assert.equal(badgeOn(janToFeb, '2026-01-31'), '1/29 (31-28)');
  assert.equal(badgeOn(janToFeb, '2026-02-28'), '29/29 (31-28)');
  assert.equal(badgeOn(janToFeb, '2026-03-01'), 'off');
  assert.equal(badgeOn(janToFeb, '2028-02-29'), '30/30 (31-29)');
});

test('wrapped schedules need a real starting day in their starting month and year', () => {
  const leapDay = { month: 2, startDay: 29, endDay: 2 };
  assert.equal(badgeOn(leapDay, '2026-03-01'), 'off');
  assert.equal(badgeOn(leapDay, '2028-02-29'), '1/3 (29-2)');
  assert.equal(badgeOn(leapDay, '2028-03-02'), '3/3 (29-2)');
  assert.equal(badgeOn(leapDay, '2028-03-03'), 'off');
  assert.equal(badgeOn({ startDay: 31, endDay: 2 }, '2026-05-01'), 'off');

  const newYear = { month: 12, startDay: 31, endDay: 2 };
  assert.equal(badgeOn(newYear, '2026-12-31'), '1/3 (31-2)');
  assert.equal(badgeOn(newYear, '2027-01-02'), '3/3 (31-2)');
  assert.equal(badgeOn(newYear, '2027-02-01'), 'off');
});

test('resolvePersonaBadges only emits secondaryBadge when a secondary image exists', () => {
  const manifest = {
    statusBadge: {
      default: { tone: 'amber', text: 'Default online', secondaryText: 'Secondary online' },
      schedules: [{ startDay: 14, endDay: 20, tone: 'rose', text: 'Active day {day}/{totalDays}', secondaryText: 'Secondary day {day}' }],
    },
  };

  const withoutSecondary = resolvePersonaBadges('sample-persona', manifest, false, new Date('2026-12-16T10:00:00+08:00'), 'Asia/Shanghai');
  assert.deepEqual(withoutSecondary, {
    badge: { tone: 'rose', text: 'Active day 3/7' },
    secondaryBadge: null,
  });

  const withSecondary = resolvePersonaBadges('sample-persona', manifest, true, new Date('2026-12-16T10:00:00+08:00'), 'Asia/Shanghai');
  assert.deepEqual(withSecondary, {
    badge: { tone: 'rose', text: 'Active day 3/7' },
    secondaryBadge: { tone: 'rose', text: 'Secondary day 3' },
  });

  const normalWithSecondary = resolvePersonaBadges('sample-persona', manifest, true, new Date('2026-12-12T10:00:00+08:00'), 'Asia/Shanghai');
  assert.deepEqual(normalWithSecondary, {
    badge: { tone: 'amber', text: 'Default online' },
    secondaryBadge: { tone: 'amber', text: 'Secondary online' },
  });
});
