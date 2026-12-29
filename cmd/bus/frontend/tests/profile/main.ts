import { mount } from 'svelte';
import * as api from '../dist/profile-bindings/github.com/kamune-org/kamune/cmd/bus/internal/window/v3service';
import Profile from './Profile.svelte';

mount(Profile, { target: document.getElementById('app')!, props: { service: api } });
