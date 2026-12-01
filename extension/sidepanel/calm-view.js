/* SPDX-License-Identifier: Apache-2.0
/* Copyright 2026 Atlas Omnia
 * Calm view adapter: preserves the local-controls view hook; transport lives
 * in broker.mjs. Like the port source, all remote text uses textContent.
 */
window.HermesCalmView = Object.freeze({
  syncEmpty() {
    const empty = document.getElementById('emptyState');
    if (empty) empty.hidden = !!document.getElementById('messageHistory')?.children.length || !!document.getElementById('localControlRequests')?.children.length;
  }
});
