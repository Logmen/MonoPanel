const focusable = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function stops(root: ParentNode | null): HTMLElement[] {
  return root ? [...root.querySelectorAll<HTMLElement>(focusable)].filter((e) => e.getClientRects().length > 0) : [];
}

/** Keyboard focus of a dialog. It starts on the first field, or, where there is
 *  nothing to fill in, on the first button below: that one is «Cancel», so an
 *  Enter pressed too early deletes nothing. Tab stays inside while the dialog is
 *  open, and on close the focus goes back to the button that opened it. */
export function dialogFocus(node: HTMLElement) {
  const before = document.activeElement as HTMLElement | null;
  // A dialog that puts the cursor somewhere itself does so right after it
  // opens (FileManager's prompt): leave that alone.
  const timer = setTimeout(() => {
    if (node.contains(document.activeElement)) return;
    const field = stops(node.querySelector('[data-dialog-body]')).find((e) => /^(INPUT|SELECT|TEXTAREA)$/.test(e.tagName));
    (field ?? stops(node.querySelector('[data-dialog-footer]'))[0] ?? node).focus();
  });
  function key(e: KeyboardEvent) {
    if (e.key !== 'Tab') return;
    const all = stops(node);
    if (!all.length) { e.preventDefault(); return; }
    const first = all[0], last = all[all.length - 1], at = document.activeElement;
    if (e.shiftKey && (at === first || at === node)) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && at === last) { e.preventDefault(); first.focus(); }
  }
  node.addEventListener('keydown', key);
  return {
    destroy() {
      clearTimeout(timer);
      node.removeEventListener('keydown', key);
      if (before?.isConnected && (node.contains(document.activeElement) || document.activeElement === document.body)) before.focus();
    }
  };
}
