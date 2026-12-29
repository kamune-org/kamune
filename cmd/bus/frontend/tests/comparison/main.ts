import { mount } from 'svelte';
import Trial from './Trial.svelte';
import type { Pair } from './scoring';

declare const SCENARIOS: Pair[];
mount(Trial, { target: document.body, props: { cases: SCENARIOS } });
