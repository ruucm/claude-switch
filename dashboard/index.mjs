import { defineFeaturePlugin } from 'openclaw/plugin-sdk/feature-plugin';
import { registerDashboard, registerWorker } from './methods.mjs';

// Board bindings and the background worker. No agent tools, native browser code or session actions.
export const createPlugin = hashes => defineFeaturePlugin({
  contract: { pluginId: 'claude-switch', operations: {}, events: {} },
  name: 'Claude Switch',
  description: 'Keep Claude subscription limits fresh, run auto-switch in the background and show both on a dashboard. Requires operator.admin.',
  setup(api) {
    registerDashboard(api, hashes, registerWorker(api, hashes));
    return {};
  }
});
