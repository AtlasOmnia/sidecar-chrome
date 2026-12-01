// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
export class ChatSession {
  constructor(broker, notify = () => {}) {
    this.broker = broker; this.notify = notify;
    this.state = 'idle'; this.conversationId = null; this.turn = null;
  }
  get busy() { return this.turn !== null; }
  setState(value) { this.state = value; this.notify({ type: 'state', state: value }); }
  newChat() {
    if (this.busy) return false;
    this.conversationId = null; this.setState('idle'); return true;
  }
  async send(message, tab = null) {
    if (this.busy || !message.trim()) return false;
    const turn = { controller: new AbortController(), stopping: false, stopPromise: null };
    this.turn = turn; this.setState('streaming');
    const timer = setTimeout(() => turn.controller.abort(new Error('Reply timed out; start a new chat before retrying.')), 300000);
    try {
      await this.broker.chat({ message, conversationId: this.conversationId, tab }, turn.controller.signal, event => {
        if (this.turn !== turn) return;
        if (event.event === 'meta') {
          if (typeof event.data.conversationId !== 'string' || !event.data.conversationId) throw new Error('Invalid conversation identifier');
          this.conversationId = event.data.conversationId;
          if (turn.stopping) this.stop();
        }
        if (event.event === 'error') throw new Error(event.data.message || 'The agent could not complete this reply.');
        if (!turn.stopping) this.notify({ type: event.event, data: event.data });
      });
      this.setState(turn.stopping ? 'stopped' : 'idle');
    } catch (error) {
      if (turn.stopping && turn.stopConfirmed) this.setState('stopped');
      else { this.setState('error'); this.notify({ type: 'error', message: error.message || 'Could not reach the Sidecar broker. Start the Hermes gateway and retry.' }); }
    } finally {
      clearTimeout(timer); clearTimeout(turn.stopTimer);
      if (this.turn === turn) this.turn = null;
      this.notify({ type: 'settled' });
    }
    return true;
  }
  async stop() {
    const turn = this.turn;
    if (!turn) return;
    turn.stopping = true; this.setState('stopping');
    if (turn.stopPromise) return turn.stopPromise;
    if (!this.conversationId) {
      // The request may not yet have returned its meta event. Do not send a
      // different session's ID, and do not claim a server stop from fetch abort.
      turn.stopTimer ||= setTimeout(() => turn.controller.abort(new Error('Stopped waiting locally; server stop was not confirmed.')), 5000);
      return;
    }
    turn.stopPromise = (async () => {
      try { await this.broker.stop(this.conversationId); turn.stopConfirmed = true; }
      catch { this.notify({ type: 'error', message: 'Stopped waiting locally; the broker could not confirm the server stopped.' }); }
      finally { turn.controller.abort(); }
    })();
    return turn.stopPromise;
  }
}
