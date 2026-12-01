// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Atlas Omnia
export const TOOL_SCHEMAS = {
  "chrome.tabs.list": {
    "type": "object",
    "description": "No required parameters. Tabs carry their origin only; pass includeDetails: true for title and full URL (counts as reading every returned site).",
    "properties": {
      "includeDetails": {
        "type": "boolean"
      }
    }
  },
  "chrome.tabs.query": {
    "type": "object",
    "description": "Chrome tabs.query-style filter object. Tabs carry their origin only; pass includeDetails: true for title and full URL (counts as reading every returned site; required for title or url filters).",
    "properties": {
      "includeDetails": {
        "type": "boolean"
      }
    }
  },
  "chrome.tabs.activate": {
    "type": "object",
    "required": [
      "tabId"
    ],
    "properties": {
      "tabId": {
        "type": "number"
      }
    }
  },
  "chrome.tabs.create": {
    "type": "object",
    "properties": {
      "url": {
        "type": "string"
      },
      "active": {
        "type": "boolean"
      },
      "pinned": {
        "type": "boolean"
      },
      "windowId": {
        "type": "number"
      },
      "index": {
        "type": "number"
      }
    }
  },
  "chrome.tabs.close": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "tabIds": {
        "type": "array",
        "items": {
          "type": "number"
        }
      }
    }
  },
  "chrome.tabs.reload": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "bypassCache": {
        "type": "boolean"
      }
    }
  },
  "chrome.windows.list": {
    "type": "object",
    "properties": {
      "populate": {
        "type": "boolean"
      },
      "includeDetails": {
        "type": "boolean"
      }
    }
  },
  "chrome.windows.focus": {
    "type": "object",
    "required": [
      "windowId"
    ],
    "properties": {
      "windowId": {
        "type": "number"
      }
    }
  },
  "chrome.navigate": {
    "type": "object",
    "required": [
      "url"
    ],
    "properties": {
      "url": {
        "type": "string"
      },
      "tabId": {
        "type": "number"
      }
    }
  },
  "chrome.screenshot": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      }
    }
  },
  "chrome.dom.snapshot": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      }
    }
  },
  "chrome.accessibility.snapshot": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      },
      "rootSelector": {
        "type": "string"
      },
      "maxNodes": {
        "type": "number"
      },
      "includeHidden": {
        "type": "boolean"
      }
    }
  },
  "chrome.findElement": {
    "type": "object",
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "role": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "placeholder": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "exact": {
        "type": "boolean"
      },
      "index": {
        "type": "number"
      },
      "visual": {
        "type": "boolean"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.click": {
    "type": "object",
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "role": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "placeholder": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "visual": {
        "type": "boolean"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.clickByText": {
    "type": "object",
    "properties": {
      "text": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "role": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "nodeId": {
        "type": "string"
      },
      "exact": {
        "type": "boolean"
      },
      "index": {
        "type": "number"
      },
      "visual": {
        "type": "boolean"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.clickAt": {
    "type": "object",
    "required": [
      "x",
      "y"
    ],
    "properties": {
      "x": {
        "type": "number"
      },
      "y": {
        "type": "number"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      },
      "button": {
        "type": "number"
      },
      "clickCount": {
        "type": "number"
      },
      "visual": {
        "type": "boolean"
      }
    }
  },
  "chrome.type": {
    "type": "object",
    "required": [
      "text"
    ],
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "role": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "placeholder": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "clear": {
        "type": "boolean"
      },
      "visual": {
        "type": "boolean"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.typeIntoField": {
    "type": "object",
    "required": [
      "text"
    ],
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "role": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "placeholder": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "clear": {
        "type": "boolean"
      },
      "replace": {
        "type": "boolean"
      },
      "selectionStart": {
        "type": "number"
      },
      "selectionEnd": {
        "type": "number"
      },
      "visual": {
        "type": "boolean"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.keypress": {
    "type": "object",
    "required": [
      "selector",
      "keys"
    ],
    "properties": {
      "selector": {
        "type": "string"
      },
      "keys": {
        "type": [
          "string",
          "array"
        ],
        "description": "A single key string or list of keys"
      },
      "tabId": {
        "type": "number"
      }
    }
  },
  "chrome.waitForSelector": {
    "type": "object",
    "required": [
      "selector"
    ],
    "properties": {
      "selector": {
        "type": "string"
      },
      "tabId": {
        "type": "number"
      },
      "timeoutMs": {
        "type": "number"
      }
    }
  },
  "chrome.selection.get": {
    "type": "object",
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.selection.set": {
    "type": "object",
    "required": [
      "start"
    ],
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "start": {
        "type": "number"
      },
      "end": {
        "type": "number"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.clipboard.readText": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.clipboard.writeText": {
    "type": "object",
    "required": [
      "text"
    ],
    "properties": {
      "text": {
        "type": "string"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.clipboard.pasteText": {
    "type": "object",
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "placeholder": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "clear": {
        "type": "boolean"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.uploadFile": {
    "type": "object",
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "fileName": {
        "type": "string"
      },
      "mimeType": {
        "type": "string"
      },
      "fileBase64": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "files": {
        "type": "array"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.downloads.list": {
    "type": "object",
    "properties": {
      "id": {
        "type": "number"
      },
      "url": {
        "type": "string"
      },
      "filenameRegex": {
        "type": "string"
      },
      "state": {
        "type": "string"
      },
      "limit": {
        "type": "number"
      }
    }
  },
  "chrome.downloads.wait": {
    "type": "object",
    "properties": {
      "id": {
        "type": "number"
      },
      "url": {
        "type": "string"
      },
      "filenameRegex": {
        "type": "string"
      },
      "state": {
        "type": "string"
      },
      "timeoutMs": {
        "type": "number"
      },
      "pollMs": {
        "type": "number"
      }
    }
  },
  "chrome.downloads.cancel": {
    "type": "object",
    "required": [
      "id"
    ],
    "properties": {
      "id": {
        "type": "number"
      }
    }
  },
  "chrome.downloads.open": {
    "type": "object",
    "required": [
      "id"
    ],
    "properties": {
      "id": {
        "type": "number"
      }
    }
  },
  "chrome.visual.cursor.move": {
    "type": "object",
    "required": [
      "x",
      "y"
    ],
    "properties": {
      "x": {
        "type": "number"
      },
      "y": {
        "type": "number"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      },
      "durationMs": {
        "type": "number"
      },
      "clearAfterMs": {
        "type": "number"
      }
    }
  },
  "chrome.visual.highlightElement": {
    "type": "object",
    "properties": {
      "nodeId": {
        "type": "string"
      },
      "selector": {
        "type": "string"
      },
      "role": {
        "type": "string"
      },
      "name": {
        "type": "string"
      },
      "text": {
        "type": "string"
      },
      "placeholder": {
        "type": "string"
      },
      "label": {
        "type": "string"
      },
      "exact": {
        "type": "boolean"
      },
      "index": {
        "type": "number"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      },
      "color": {
        "type": "string"
      },
      "durationMs": {
        "type": "number"
      },
      "clearAfterMs": {
        "type": "number"
      }
    }
  },
  "chrome.visual.highlightRect": {
    "type": "object",
    "required": [
      "x",
      "y",
      "width",
      "height"
    ],
    "properties": {
      "x": {
        "type": "number"
      },
      "y": {
        "type": "number"
      },
      "width": {
        "type": "number"
      },
      "height": {
        "type": "number"
      },
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      },
      "color": {
        "type": "string"
      },
      "durationMs": {
        "type": "number"
      },
      "clearAfterMs": {
        "type": "number"
      }
    }
  },
  "chrome.visual.clear": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "frameId": {
        "type": "number"
      }
    }
  },
  "chrome.frames.list": {
    "type": "object",
    "properties": {
      "tabId": {
        "type": "number"
      }
    }
  },
  // 0.4.0 Mail Lane: semantic mail tools served by a site adapter (src/adapters). Draft tools have no send step.
  "chrome.mail.ready": {
    "type": "object",
    "description": "Whether the mail page in this tab can be used: adapter, page build, signed-in account check, lane and model-endpoint check. Reads no message content.",
    "properties": {
      "tabId": {
        "type": "number"
      }
    }
  },
  "chrome.mail.list": {
    "type": "object",
    "description": "List messages of the open (or named) folder as compact JSON: id, from, subject, received, unread, hasAttachments, snippet (<=160 characters). Does not open any message.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "folder": {
        "type": "string"
      },
      "limit": {
        "type": "number",
        "minimum": 1,
        "maximum": 50
      },
      "unreadOnly": {
        "type": "boolean"
      },
      "since": {
        "type": "string"
      }
    }
  },
  "chrome.mail.search": {
    "type": "object",
    "required": [
      "query"
    ],
    "description": "Run a mailbox search and list the results like chrome.mail.list. Does not open any message.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "query": {
        "type": "string"
      },
      "folder": {
        "type": "string"
      },
      "limit": {
        "type": "number",
        "minimum": 1,
        "maximum": 50
      }
    }
  },
  "chrome.mail.open": {
    "type": "object",
    "required": [
      "id"
    ],
    "description": "Open one message by id (from list or search) and return from, to, cc, subject, received, cleaned body_text (hidden text, tracking pixels and link tracking removed; quoted history separate), attachment names and prompt_like. A message that was unread is marked unread again (readStateRestored).",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "id": {
        "type": "string"
      }
    }
  },
  "chrome.mail.draftNew": {
    "type": "object",
    "description": "Start a new draft with to, cc, subject and body. Never sends; there is no send step. Returns draftId.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "to": {
        "type": "array",
        "items": {
          "type": "string"
        }
      },
      "cc": {
        "type": "array",
        "items": {
          "type": "string"
        }
      },
      "subject": {
        "type": "string"
      },
      "body": {
        "type": "string"
      }
    }
  },
  "chrome.mail.draftReply": {
    "type": "object",
    "required": [
      "id",
      "body"
    ],
    "description": "Start a reply (or reply all) draft to message id with body above the quoted message. Never sends. Returns draftId.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "id": {
        "type": "string"
      },
      "body": {
        "type": "string"
      },
      "replyAll": {
        "type": "boolean"
      }
    }
  },
  "chrome.mail.draftUpdate": {
    "type": "object",
    "required": [
      "draftId"
    ],
    "description": "Change to, cc, subject or body of an open draft from this session. Never sends.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "draftId": {
        "type": "string"
      },
      "to": {
        "type": "array",
        "items": {
          "type": "string"
        }
      },
      "cc": {
        "type": "array",
        "items": {
          "type": "string"
        }
      },
      "subject": {
        "type": "string"
      },
      "body": {
        "type": "string"
      }
    }
  },
  "chrome.mail.draftSave": {
    "type": "object",
    "required": [
      "draftId"
    ],
    "description": "Save an open draft to Drafts. Never sends.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "draftId": {
        "type": "string"
      }
    }
  },
  // 0.4.3 wire-only bytes: the broker resolves the model's filePath and authenticates its approved-dir marker.
  "chrome.mail.draftAttach": {
    "type": "object",
    "required": ["draftId", "fileName", "fileBase64", "mimeType"],
    "description": "Attach an approved PDF to a draft; never sends.",
    "properties": {"tabId": {"type": "number"}, "draftId": {"type": "string"}, "fileName": {"type": "string"},
      "fileBase64": {"type": "string"}, "mimeType": {"type": "string"}}
  },
  "chrome.mail.draftReadback": {
    "type": "object",
    "required": [
      "draftId"
    ],
    "description": "Read back an open draft as saved on the page: to, cc, subject, body_sha256, body_chars, inReplyTo, saved, folder. The body itself is not returned.",
    "properties": {
      "tabId": {
        "type": "number"
      },
      "draftId": {
        "type": "string"
      }
    }
  },
  // 0.4.2: the profile's own mail tab (opened as an agent workspace tab on a granted mail site; reused; closed).
  "chrome.mail.openTab": {
    "type": "object",
    "description": "Open this profile's mail tab on its granted mail site, or reuse the one already open. Returns tabId.",
    "properties": {
      "site": {
        "type": "string"
      }
    }
  },
  "chrome.mail.closeTab": {
    "type": "object",
    "description": "Close this profile's mail tab (or tabs). Never closes the person's tabs or another profile's.",
    "properties": {
      "tabId": {
        "type": "number"
      }
    }
  }
}
