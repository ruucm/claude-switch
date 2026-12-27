import { defineFeaturePlugin } from 'openclaw/plugin-sdk/feature-plugin';
import { registerDashboard } from './methods.mjs';

// Board bindings only. No agent tools, native browser code or session actions.
export const createPlugin = hashes => defineFeaturePlugin({
  contract: { pluginId: 'claude-switch', operations: {}, events: {} },
  name: 'Claude Switch',
  description: 'Read local subscription limits and change the shared Claude login. Requires operator.admin.',
  setup(api) {
    registerDashboard(api, hashes);
    return {};
  }
});
