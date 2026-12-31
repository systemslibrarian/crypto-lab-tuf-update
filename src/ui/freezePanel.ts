import { freezeWindow } from '../tuf/scenarios';
import { LIFETIME } from '../tuf/repo';
import { control, evidenceRetired, h, numberInput, panelIntro, readNumber, threatModel, verdict } from './dom';
import { checkList } from './checks';

export const NEGATIVE_CLAIM = `A client that receives only a replay of the metadata it already trusts cannot tell from that metadata whether a newer release exists. Expiry bounds how long the replay passes — ${LIFETIME.timestamp} hours here, the timestamp’s lifetime — but does not guarantee that the client gets the latest release: until then every check passes, and the client keeps running the release the fix replaces.`;

export function renderFreezePanel(root: HTMLElement): void {
  const hourIn = numberInput('fz-hour', '605', 6);
  const out = h('div', { id: 'fz-out', 'aria-live': 'polite' });
  let shown = false;
  hourIn.addEventListener('input', () => {
    if (!shown) return;
    shown = false;
    out.replaceChildren(evidenceRetired('The hour changed, so the result above no longer matches it. Press “Replay the client’s own metadata” again.'));
  });
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'fz-run' }, 'Replay the client’s own metadata') as HTMLButtonElement;
  run.addEventListener('click', async () => {
    const now = readNumber(hourIn, 596, 720, true);
    shown = true;
    if (now === null) {
      out.replaceChildren(verdict('fail', 'REFUSED — the hour must be a whole number from 596 to 720.'));
      out.querySelector('.verdict')?.setAttribute('data-verdict', 'refused-input');
      return;
    }
    run.disabled = true;
    try {
      const r = await freezeWindow(now);
      const enforced = r.result.rows.filter((c) => c.enforced);
      const allGreen = r.result.outcome !== 'refused' && enforced.every((c) => c.ok);
      const frozen = allGreen && r.result.installed !== '1.4.2' && now >= r.fixPublishedAt;
      out.replaceChildren(
        h(
          'dl',
          { class: 'readout' },
          h('dt', {}, 'The fix, 1.4.2, was published at'), h('dd', {}, h('code', {}, `hour ${r.fixPublishedAt}`)),
          h('dt', {}, 'The replayed timestamp expires at'), h('dd', {}, h('code', { 'data-field': 'expires' }, `hour ${r.replayedExpires}`)),
          h('dt', {}, 'The client runs'), h('dd', {}, h('code', { 'data-field': 'runs' }, r.result.installed ?? '(update refused)')),
        ),
        checkList('fz-checks', r.result.rows),
        frozen
          ? verdict('alarm', `EVERY CHECK PASSED — AND THE CLIENT STILL RUNS 1.4.1, ${now - r.fixPublishedAt} hours after the fix. From hour ${r.replayedExpires} this replay is refused.`)
          : r.result.outcome === 'refused'
            ? verdict('pass', `REFUSED — ${r.result.reason ?? ''}. From hour ${r.replayedExpires} the replay fails and the client reports a problem. Refusing does not install the fix: the client still runs ${r.result.installed ?? '1.4.1'} until it reaches fresh, legitimate metadata.`)
            : verdict('pass', 'NOTHING NEW YET — the fix has not been published at this hour.'),
        frozen ? h('div', { class: 'negative-claim', 'data-claim': 'negative' }, h('p', { class: 'negative-claim-title' }, 'What TUF does NOT guarantee'), h('p', {}, NEGATIVE_CLAIM)) : '',
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', frozen ? 'all-checks-passed-still-vulnerable' : r.result.outcome === 'refused' ? 'expired' : 'nothing-new');
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'The freeze window',
      'TUF stops a freeze; it does not prevent one. The client last updated at hour 595 and trusts the timestamp signed at hour 588, which expires at hour 612. At hour 600 the repository publishes 1.4.2. A mirror simply keeps serving the client what it already has. An unchanged timestamp means “nothing new”, and the specification says to stop there without error.',
      'The check that ends the freeze is expiry: when the trusted timestamp expires, the client refuses to go on. Pick the hour and run it.',
    ),
    h('div', { class: 'controls' }, control('fz-hour', 'Hour of the client’s update', hourIn, 'A whole number from 596 to 720. Try 605, then 612.')),
    h('div', { class: 'action-row' }, run),
    out,
    threatModel({
      attacker: 'A mirror with no keys.',
      access: 'The metadata the client already has.',
      trusted: 'Every repository key, and the client’s clock.',
      success: 'The client keeps running 1.4.1 after 1.4.2 is published, and reports no problem.',
      notShown: 'A client clock the attacker can set back; the repository’s cost of a shorter timestamp lifetime (more frequent online signing).',
    }),
    h('h3', {}, 'Where this lesson stops'),
    h(
      'ul',
      { class: 'plain-list' },
      h('li', {}, 'Everything runs in one page: repository, mirror and client are simulated, though every signature and hash is real.'),
      h('li', {}, 'Delegated targets roles, consistent snapshots, hashed bin delegations and multi-repository setups are not modelled.'),
      h('li', {}, 'When the version is unchanged, the client keeps its trusted timestamp, checks its expiry, and goes on with the trusted snapshot and targets it names — that is the expiry check that ends the window.'),
    ),
  );
}
