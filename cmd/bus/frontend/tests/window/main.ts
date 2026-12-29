import { mount } from 'svelte';
import * as api from '../dist/bindings/github.com/kamune-org/kamune/cmd/bus/internal/window/v3service';
import Window from '../../src/lib/v3/Window.svelte';
import type { RouteService, V3Service } from '../../src/lib/v3/storage';

function routeInfo(info: Awaited<ReturnType<typeof api.Route>>, kind: RouteService) {
  if (info.route.service !== kind) throw new Error('Unexpected service');
  return { ...info, route: { ...info.route, service: kind } };
}

// Check the entire binding surface against the dialogs. Narrow strings
// that Wails cannot infer from the Go request and response types.
const service: V3Service = {
  ...api,
  async Route(profile, contact, kind) {
    return routeInfo(await api.Route(profile, contact, kind), kind);
  },
  async SetRoute(route) {
    return routeInfo(await api.SetRoute(route), route.service);
  },
  async BeginDeploymentReplacement(request) {
    const question = await api.BeginDeploymentReplacement(request);
    if (question.pairing !== '' || !question.issue || !question.previous_deployment_fingerprint) {
      await api.ConfirmDeploymentReplacement(request.profile_id, question.request_id, false);
      throw new Error('Unexpected replacement');
    }
    return { ...question, pairing: '' as const };
  },
  async BeginInvitation(request, link) {
    const question = await api.BeginInvitation(request, link);
    if (question.pairing !== request.pairing) {
      await api.ConfirmInvitation(request.profile_id, question.request_id, false);
      throw new Error('Unexpected invitation purpose');
    }
    return { ...question, pairing: request.pairing };
  },
};

mount(Window, { target: document.getElementById('app')!, props: { service } });
