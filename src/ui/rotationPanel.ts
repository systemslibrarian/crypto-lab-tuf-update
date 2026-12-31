import { rotation } from '../tuf/scenarios';
import type { UpdateResult } from '../tuf/client';
import { h, note, panelIntro, verdict } from './dom';
import { checkList } from './checks';

const step = (n: number, title: string, r: UpdateResult, key: string, good: boolean): HTMLElement =>
  h(
    'li',
    { class: 'step', 'data-step': key, 'data-outcome': r.outcome, 'data-installed': r.installed ?? '' },
    h('p', { class: 'step-head' }, h('strong', {}, `${n}. ${title}`)),
    h('p', {}, r.outcome === 'refused' ? `Refused: ${r.reason}` : `${r.outcome === 'installed' ? 'Installed' : 'Kept'} photo-app ${r.installed}.`),
    h('details', { class: 'disclosure' }, h('summary', {}, 'The client’s checks'), checkList(`rt-${key}-checks`, r.rows)),
    good ? '' : h('p', { class: 'row-note' }, 'The attacker’s step.'),
  );

export function renderRotationPanel(root: HTMLElement): void {
  const out = h('div', { id: 'rt-out', 'aria-live': 'polite' });
  const run = h('button', { class: 'btn btn-primary', type: 'button', id: 'rt-run' }, 'Steal the targets key, then rotate it') as HTMLButtonElement;
  run.addEventListener('click', async () => {
    run.disabled = true;
    try {
      const r = await rotation();
      const ok = r.beforeRotation.outcome === 'installed' && r.rootUpdate.outcome === 'installed' && r.afterRotation.outcome === 'refused' && r.forgedRoot.outcome === 'refused';
      out.replaceChildren(
        h(
          'ol',
          { class: 'steps', id: 'rt-steps' },
          step(1, 'Before anyone notices: the stolen targets key signs a backdoored 1.4.2', r.beforeRotation, 'before', false),
          step(2, `Root v${r.newRoot.signed.version}, signed by two of the three root keys, names a new targets key; 1.4.3 is released under it`, r.rootUpdate, 'root', true),
          step(3, 'The attacker tries the stolen key again', r.afterRotation, 'after', false),
          step(4, 'The attacker forges a root of its own, signed with one root key', r.forgedRoot, 'forged-root', false),
        ),
        ok
          ? verdict('pass', 'RECOVERED — the backdoor got in once, but after root v2 the stolen key’s signatures count for nothing, and one root key cannot sign a new root.')
          : verdict('fail', 'UNEXPECTED — the rotation did not behave as the specification requires.'),
      );
      out.querySelector('.verdict')?.setAttribute('data-verdict', ok ? 'recovered' : 'unexpected');
    } finally {
      run.disabled = false;
    }
  });
  root.replaceChildren(
    panelIntro(
      'Rotating keys through root',
      'Suppose the targets key is stolen. With the repository’s online keys (also taken, or a cooperative mirror), the attacker can ship a backdoor until the repository reacts. TUF cannot undo that install; what it offers is recovery. The repository publishes a new root, signed by a threshold of the old root keys and of its own, naming a new targets key. Clients accept root versions one at a time on exactly that rule.',
    ),
    h('div', { class: 'action-row' }, run),
    out,
    note('caveat', 'The install in step 1 is real: rotation limits the damage to the time before the new root is published. Thresholds on the targets role (more than one signature) would have stopped a single stolen key outright.'),
  );
}
