// A dialog closes with a click outside it. The browser also gives that click when the
// press began inside and only its release was outside (selecting the text of a field, or
// of the log): those are left out here, for every dialog, before anyone hears them.

const OUTSIDE = "dialog, .sub-modal-layer";

export function ignoreDragsOutside(root = document) {
  let pressed = null;
  root.addEventListener("pointerdown", (ev) => (pressed = ev.target), true);
  root.addEventListener(
    "click",
    (ev) => {
      if (ev.target !== pressed && ev.target instanceof Element && ev.target.matches(OUTSIDE)) {
        ev.stopPropagation();
      }
    },
    true,
  );
}
