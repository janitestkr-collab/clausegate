import type { ReplayStep, SplitGateViewModel } from './replay-model.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs: Record<string, string | number> = {},
  text?: string,
): SVGElementTagNameMap[K] {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  if (text !== undefined) {
    el.textContent = text;
  }
  return el;
}

export type GateSelectionId = 'auto' | 'gateway' | 'boundary';

function makeInteractiveGroup(
  id: GateSelectionId,
  ariaLabel: string,
  selected: GateSelectionId | null,
  onSelect: (id: GateSelectionId) => void,
): SVGGElement {
  const g = svgEl('g', {
    class: selected === id ? 'cg-gate-hit is-selected' : 'cg-gate-hit',
    role: 'button',
    tabindex: '0',
    'aria-label': ariaLabel,
    'aria-pressed': selected === id ? 'true' : 'false',
    'data-gate': id,
  });
  g.addEventListener('click', () => onSelect(id));
  g.addEventListener('keydown', (ev: KeyboardEvent) => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      onSelect(id);
    }
  });
  return g;
}

/**
 * 2D orthographic recessed pocket shutter for a horizontal channel.
 * Open = leaves retracted into top/bottom pockets; Closed = flush sealed vertical bar.
 */
function buildHorizontalShutter(
  x: number,
  topY: number,
  bottomY: number,
  isOpen: boolean,
  shutterId?: string,
): SVGGElement {
  const attrs: Record<string, string | number> = {
    class: isOpen ? 'cg-shutter is-open' : 'cg-shutter is-closed',
  };
  if (shutterId) {
    attrs['data-shutter'] = shutterId;
  }
  const g = svgEl('g', attrs);
  const midY = (topY + bottomY) / 2;
  const halfSpan = (bottomY - topY) / 2;
  const pocketDepth = 18;
  const frameW = 14;
  const leafW = 8;

  // Top wall pocket housing
  g.appendChild(
    svgEl('rect', {
      x: x - frameW / 2,
      y: topY - pocketDepth,
      width: frameW,
      height: pocketDepth,
      class: 'cg-pocket-housing',
    }),
  );
  // Bottom wall pocket housing
  g.appendChild(
    svgEl('rect', {
      x: x - frameW / 2,
      y: bottomY,
      width: frameW,
      height: pocketDepth,
      class: 'cg-pocket-housing',
    }),
  );

  // Subtle recessed slot guide inside channel
  g.appendChild(
    svgEl('line', {
      x1: x,
      y1: topY,
      x2: x,
      y2: bottomY,
      class: 'cg-shutter-slot',
    }),
  );

  // Top shutter leaf (slides up into top pocket when open)
  g.appendChild(
    svgEl('rect', {
      x: x - leafW / 2,
      y: topY,
      width: leafW,
      height: halfSpan,
      class: 'cg-leaf cg-leaf-h-top',
    }),
  );

  // Bottom shutter leaf (slides down into bottom pocket when open)
  g.appendChild(
    svgEl('rect', {
      x: x - leafW / 2,
      y: midY,
      width: leafW,
      height: halfSpan,
      class: 'cg-leaf cg-leaf-h-bottom',
    }),
  );

  // Center flush seal seam visible when closed
  g.appendChild(
    svgEl('line', {
      x1: x - leafW / 2,
      y1: midY,
      x2: x + leafW / 2,
      y2: midY,
      class: 'cg-leaf-seam',
    }),
  );

  // Pocket cap ticks flush with rails
  g.appendChild(
    svgEl('rect', {
      x: x - frameW / 2 - 2,
      y: topY - 3,
      width: frameW + 4,
      height: 3,
      class: 'cg-pocket-cap',
    }),
  );
  g.appendChild(
    svgEl('rect', {
      x: x - frameW / 2 - 2,
      y: bottomY,
      width: frameW + 4,
      height: 3,
      class: 'cg-pocket-cap',
    }),
  );

  return g;
}

/**
 * 2D orthographic recessed pocket shutter for a vertical channel (mobile).
 * Open = leaves retracted into left/right side pockets; Closed = flush horizontal bar.
 */
function buildVerticalShutter(
  y: number,
  leftX: number,
  rightX: number,
  isOpen: boolean,
): SVGGElement {
  const g = svgEl('g', {
    class: isOpen ? 'cg-shutter is-open' : 'cg-shutter is-closed',
  });
  const midX = (leftX + rightX) / 2;
  const halfSpan = (rightX - leftX) / 2;
  const pocketDepth = 12;
  const frameH = 12;
  const leafH = 7;

  // Left pocket housing
  g.appendChild(
    svgEl('rect', {
      x: leftX - pocketDepth,
      y: y - frameH / 2,
      width: pocketDepth,
      height: frameH,
      class: 'cg-pocket-housing',
    }),
  );
  // Right pocket housing
  g.appendChild(
    svgEl('rect', {
      x: rightX,
      y: y - frameH / 2,
      width: pocketDepth,
      height: frameH,
      class: 'cg-pocket-housing',
    }),
  );

  // Recessed slot line across lane
  g.appendChild(
    svgEl('line', {
      x1: leftX,
      y1: y,
      x2: rightX,
      y2: y,
      class: 'cg-shutter-slot',
    }),
  );

  // Left leaf (slides left into pocket when open)
  g.appendChild(
    svgEl('rect', {
      x: leftX,
      y: y - leafH / 2,
      width: halfSpan,
      height: leafH,
      class: 'cg-leaf cg-leaf-v-left',
    }),
  );

  // Right leaf (slides right into pocket when open)
  g.appendChild(
    svgEl('rect', {
      x: midX,
      y: y - leafH / 2,
      width: halfSpan,
      height: leafH,
      class: 'cg-leaf cg-leaf-v-right',
    }),
  );

  // Flush center seal seam when closed
  g.appendChild(
    svgEl('line', {
      x1: midX,
      y1: y - leafH / 2,
      x2: midX,
      y2: y + leafH / 2,
      class: 'cg-leaf-seam',
    }),
  );

  // Side flange ticks
  g.appendChild(
    svgEl('rect', {
      x: leftX - 3,
      y: y - frameH / 2 - 1,
      width: 3,
      height: frameH + 2,
      class: 'cg-pocket-cap',
    }),
  );
  g.appendChild(
    svgEl('rect', {
      x: rightX,
      y: y - frameH / 2 - 1,
      width: 3,
      height: frameH + 2,
      class: 'cg-pocket-cap',
    }),
  );

  return g;
}

function buildEngravedTile(
  x: number,
  y: number,
  width: number,
  height: number,
  action: string,
  host: string | null,
  centered = false,
): SVGGElement {
  const g = svgEl('g', { class: 'cg-tile-group' });
  g.appendChild(
    svgEl('rect', {
      x,
      y,
      width,
      height,
      rx: 4,
      class: 'cg-tile-box',
    }),
  );
  if (host) {
    const textX = centered ? x + width / 2 : x + 12;
    const anchor = centered ? 'middle' : 'start';
    g.appendChild(
      svgEl(
        'text',
        {
          x: textX,
          y: y + 21,
          'text-anchor': anchor,
          class: 'cg-tile-action',
        },
        action,
      ),
    );
    g.appendChild(
      svgEl(
        'text',
        {
          x: textX,
          y: y + 38,
          'text-anchor': anchor,
          class: 'cg-tile-host',
        },
        host,
      ),
    );
  } else {
    g.appendChild(
      svgEl(
        'text',
        {
          x: x + width / 2,
          y: y + height / 2 + 5,
          'text-anchor': 'middle',
          class: 'cg-tile-action',
        },
        action,
      ),
    );
  }
  return g;
}

function buildOutcomeMark(
  x: number,
  y: number,
  kind: 'pass' | 'stop' | 'warn',
  label: string,
): SVGGElement {
  const g = svgEl('g', { class: 'cg-outcome' });
  if (kind === 'pass') {
    g.appendChild(
      svgEl('path', {
        d: `M ${x} ${y - 1} L ${x + 4} ${y + 3} L ${x + 11} ${y - 6}`,
        class: 'cg-icon-pass',
      }),
    );
  } else if (kind === 'stop') {
    g.appendChild(
      svgEl('path', {
        d: `M ${x + 1} ${y - 5} L ${x + 10} ${y + 4} M ${x + 10} ${y - 5} L ${x + 1} ${y + 4}`,
        class: 'cg-icon-stop',
      }),
    );
  } else {
    g.appendChild(
      svgEl('path', {
        d: `M ${x + 5} ${y - 6} L ${x + 5} ${y + 1} M ${x + 5} ${y + 4} L ${x + 5} ${y + 5}`,
        class: 'cg-icon-warn',
      }),
    );
  }
  g.appendChild(
    svgEl(
      'text',
      {
        x: x + 19,
        y: y + 4,
        class: 'cg-outcome-text',
      },
      label,
    ),
  );
  return g;
}

/**
 * Builds the Desktop horizontal Split-Gate Airlock SVG cutaway (1440 / 1366 viewports).
 */
export function buildDesktopSplitGateSvg(
  model: SplitGateViewModel,
  selected: GateSelectionId | null,
  onSelect: (id: GateSelectionId) => void,
): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-desktop',
    viewBox: '0 0 1120 340',
    role: 'img',
    'aria-label': `Split-Gate Airlock diagram: ${model.requestAction} to ${model.requestHost} forks into OpenShell auto (${model.autoOutcome}) and ClauseGate (${model.gatedShutter1Label}, then ${model.gatedOutcome}).`,
  });

  // Recessed interior channel fill (continuous Y-fork cutaway)
  const channelPath = [
    'M 2 136',
    'L 278 136',
    'L 368 52',
    'L 1118 52',
    'L 1118 120',
    'L 396 120',
    'L 342 170',
    'L 396 220',
    'L 1118 220',
    'L 1118 288',
    'L 368 288',
    'L 278 204',
    'L 2 204',
    'Z',
  ].join(' ');

  svg.appendChild(svgEl('path', { d: channelPath, class: 'cg-channel-fill' }));

  // Outer architectural double-wall top rail
  svg.appendChild(
    svgEl('path', {
      d: 'M 2 130 L 274 130 L 364 46 L 1118 46 L 1118 52 L 368 52 L 278 136 L 2 136 Z',
      class: 'cg-wall-band',
    }),
  );

  // Outer architectural double-wall bottom rail
  svg.appendChild(
    svgEl('path', {
      d: 'M 2 204 L 278 204 L 368 288 L 1118 288 L 1118 294 L 364 294 L 274 210 L 2 210 Z',
      class: 'cg-wall-band',
    }),
  );

  // Inner wedge divider wall (double-wall chevron separating upper & lower lanes)
  svg.appendChild(
    svgEl('path', {
      d: 'M 1118 120 L 396 120 L 342 170 L 396 220 L 1118 220 L 1118 214 L 400 214 L 352 170 L 400 126 L 1118 126 Z',
      class: 'cg-wall-band',
    }),
  );

  // Lane titles
  svg.appendChild(
    svgEl('text', { x: 404, y: 34, class: 'cg-lane-title' }, 'OpenShell auto'),
  );
  svg.appendChild(
    svgEl('text', { x: 404, y: 202, class: 'cg-lane-title' }, 'ClauseGate'),
  );

  // Shared inlet engraved request piece
  svg.appendChild(
    buildEngravedTile(78, 146, 154, 48, model.requestAction, model.requestHost),
  );

  // Upper lane: OpenShell auto interactive gate + tile + outcome
  const autoGroup = makeInteractiveGroup(
    'auto',
    `Inspect OpenShell auto gate: ${model.autoOutcome}`,
    selected,
    onSelect,
  );
  autoGroup.appendChild(
    svgEl('rect', {
      x: 496,
      y: 28,
      width: 390,
      height: 112,
      class: 'cg-hit-area',
    }),
  );
  autoGroup.appendChild(buildHorizontalShutter(522, 52, 120, model.autoPassed));
  autoGroup.appendChild(
    buildEngravedTile(564, 62, 154, 48, model.requestAction, model.requestHost),
  );
  autoGroup.appendChild(
    buildOutcomeMark(
      740,
      87,
      model.autoPassed ? 'pass' : 'stop',
      model.autoOutcome,
    ),
  );
  svg.appendChild(autoGroup);

  // Lower lane shutter 1: Gateway risk check
  const gatewayGroup = makeInteractiveGroup(
    'gateway',
    `Inspect Gateway risk check: ${model.gatedShutter1Label}`,
    selected,
    onSelect,
  );
  gatewayGroup.appendChild(
    svgEl('rect', {
      x: 496,
      y: 196,
      width: 196,
      height: 116,
      class: 'cg-hit-area',
    }),
  );
  gatewayGroup.appendChild(
    buildHorizontalShutter(522, 220, 288, model.gatedShutter1Open),
  );
  gatewayGroup.appendChild(
    svgEl(
      'text',
      { x: 548, y: 259, class: 'cg-channel-note' },
      model.gatedShutter1Label,
    ),
  );
  svg.appendChild(gatewayGroup);

  // Lower lane shutter 2: Team boundary + stopped tile + outcome
  const boundaryGroup = makeInteractiveGroup(
    'boundary',
    `Inspect Team boundary gate: ${model.gatedShutter2Label}, ${model.gatedOutcome}`,
    selected,
    onSelect,
  );
  boundaryGroup.appendChild(
    svgEl('rect', {
      x: 696,
      y: 196,
      width: 340,
      height: 116,
      class: 'cg-hit-area',
    }),
  );
  boundaryGroup.appendChild(
    buildEngravedTile(704, 230, 154, 48, model.requestAction, model.requestHost),
  );
  boundaryGroup.appendChild(
    buildHorizontalShutter(876, 220, 288, model.gatedShutter2Open),
  );
  boundaryGroup.appendChild(
    buildOutcomeMark(
      904,
      255,
      model.gatedOutcome === 'Approved'
        ? 'pass'
        : model.gatedOutcome === 'Rejected'
          ? 'stop'
          : 'warn',
      model.gatedOutcome,
    ),
  );
  svg.appendChild(boundaryGroup);

  return svg;
}

/**
 * Builds the Mobile vertical Split-Gate Airlock SVG cutaway (390 / 360 viewports).
 * Places "No new findings" cleanly inside the ClauseGate lane with >= 16px safe margins.
 */
export function buildMobileSplitGateSvg(
  model: SplitGateViewModel,
  selected: GateSelectionId | null,
  onSelect: (id: GateSelectionId) => void,
): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-mobile',
    viewBox: '0 0 344 436',
    role: 'img',
    'aria-label': `Split-Gate Airlock diagram: ${model.requestAction} to ${model.requestHost} forks into OpenShell auto (${model.autoOutcome}) and ClauseGate (${model.gatedShutter1Label}, then ${model.gatedOutcome}).`,
  });

  // Recessed interior channel fill (vertical Y-fork)
  const channelPath = [
    'M 112 8',
    'L 232 8',
    'L 232 94',
    'L 318 156',
    'L 318 424',
    'L 194 424',
    'L 194 176',
    'L 172 154',
    'L 150 176',
    'L 150 424',
    'L 26 424',
    'L 26 156',
    'L 112 94',
    'Z',
  ].join(' ');
  svg.appendChild(svgEl('path', { d: channelPath, class: 'cg-channel-fill' }));

  // Outer left double-wall rail
  svg.appendChild(
    svgEl('path', {
      d: 'M 106 8 L 112 8 L 112 94 L 26 156 L 26 424 L 20 424 L 20 152 L 106 90 Z',
      class: 'cg-wall-band',
    }),
  );

  // Outer right double-wall rail
  svg.appendChild(
    svgEl('path', {
      d: 'M 232 8 L 238 8 L 238 90 L 324 152 L 324 424 L 318 424 L 318 156 L 232 94 Z',
      class: 'cg-wall-band',
    }),
  );

  // Center vertical divider wedge
  svg.appendChild(
    svgEl('path', {
      d: 'M 150 424 L 150 176 L 172 154 L 194 176 L 194 424 L 188 424 L 188 180 L 172 164 L 156 180 L 156 424 Z',
      class: 'cg-wall-band',
    }),
  );

  // Top shared inlet tile
  svg.appendChild(
    buildEngravedTile(118, 22, 108, 46, model.requestAction, model.requestHost, true),
  );

  // Lane titles inside lanes
  svg.appendChild(
    svgEl(
      'text',
      { x: 88, y: 184, 'text-anchor': 'middle', class: 'cg-lane-title-sm' },
      'OpenShell auto',
    ),
  );
  svg.appendChild(
    svgEl(
      'text',
      { x: 256, y: 184, 'text-anchor': 'middle', class: 'cg-lane-title-sm' },
      'ClauseGate',
    ),
  );

  // Left lane: OpenShell auto
  const autoGroup = makeInteractiveGroup(
    'auto',
    `Inspect OpenShell auto gate: ${model.autoOutcome}`,
    selected,
    onSelect,
  );
  autoGroup.appendChild(
    svgEl('rect', { x: 24, y: 196, width: 128, height: 224, class: 'cg-hit-area' }),
  );
  autoGroup.appendChild(buildVerticalShutter(226, 26, 150, model.autoPassed));
  autoGroup.appendChild(
    buildEngravedTile(34, 286, 108, 42, model.requestAction, null, true),
  );
  autoGroup.appendChild(
    buildOutcomeMark(44, 396, model.autoPassed ? 'pass' : 'stop', model.autoOutcome),
  );
  svg.appendChild(autoGroup);

  // Right lane shutter 1: Gateway risk check (label safely inside lane)
  const gatewayGroup = makeInteractiveGroup(
    'gateway',
    `Inspect Gateway risk check: ${model.gatedShutter1Label}`,
    selected,
    onSelect,
  );
  gatewayGroup.appendChild(
    svgEl('rect', { x: 192, y: 196, width: 128, height: 82, class: 'cg-hit-area' }),
  );
  gatewayGroup.appendChild(
    buildVerticalShutter(226, 194, 318, model.gatedShutter1Open),
  );
  gatewayGroup.appendChild(
    svgEl(
      'text',
      { x: 256, y: 262, 'text-anchor': 'middle', class: 'cg-channel-note-sm' },
      model.gatedShutter1Label,
    ),
  );
  svg.appendChild(gatewayGroup);

  // Right lane shutter 2: Team boundary + stopped tile + outcome
  const boundaryGroup = makeInteractiveGroup(
    'boundary',
    `Inspect Team boundary gate: ${model.gatedShutter2Label}, ${model.gatedOutcome}`,
    selected,
    onSelect,
  );
  boundaryGroup.appendChild(
    svgEl('rect', { x: 192, y: 278, width: 128, height: 142, class: 'cg-hit-area' }),
  );
  boundaryGroup.appendChild(
    buildEngravedTile(202, 280, 108, 42, model.requestAction, null, true),
  );
  boundaryGroup.appendChild(
    buildVerticalShutter(340, 194, 318, model.gatedShutter2Open),
  );
  boundaryGroup.appendChild(
    buildOutcomeMark(
      214,
      396,
      model.gatedOutcome === 'Approved'
        ? 'pass'
        : model.gatedOutcome === 'Rejected'
          ? 'stop'
          : 'warn',
      model.gatedOutcome,
    ),
  );
  svg.appendChild(boundaryGroup);

  return svg;
}

/**
 * Builds the single-channel Replay-the-Fix SVG cutaway showing the two sequential
 * 2D orthographic shutters opening as the wildcard proposal narrows to one advisory.
 * Shutter nodes are retained across step updates via `updateReplayChannelSvg` so
 * CSS `220ms` transform/opacity transitions fire cleanly in normal motion mode (P2-2).
 */
export function buildReplayChannelSvg(step: ReplayStep): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-replay',
    viewBox: '0 0 1120 220',
    role: 'img',
  });

  // Recessed single channel
  svg.appendChild(
    svgEl('rect', {
      x: 28,
      y: 72,
      width: 1064,
      height: 76,
      class: 'cg-channel-fill',
    }),
  );
  // Top & bottom double-wall rails
  svg.appendChild(
    svgEl('rect', { x: 28, y: 66, width: 1064, height: 6, class: 'cg-wall-band' }),
  );
  svg.appendChild(
    svgEl('rect', { x: 28, y: 148, width: 1064, height: 6, class: 'cg-wall-band' }),
  );

  // Gate labels above channel
  svg.appendChild(
    svgEl('text', { x: 420, y: 36, 'text-anchor': 'middle', class: 'cg-lane-title' }, 'Gateway risk check'),
  );
  svg.appendChild(
    svgEl('text', { x: 754, y: 36, 'text-anchor': 'middle', class: 'cg-lane-title' }, 'Team boundary'),
  );

  // Persistent shutters (reused in-place by updateReplayChannelSvg)
  svg.appendChild(buildHorizontalShutter(420, 72, 148, step.shutter1Open, '1'));
  svg.appendChild(buildHorizontalShutter(754, 72, 148, step.shutter2Open, '2'));

  // Shutter status captions below rails
  svg.appendChild(
    svgEl(
      'text',
      {
        x: 420,
        y: 190,
        'text-anchor': 'middle',
        class: 'cg-channel-note-sm',
        'data-shutter-status': '1',
      },
      step.shutter1Status,
    ),
  );
  svg.appendChild(
    svgEl(
      'text',
      {
        x: 754,
        y: 190,
        'text-anchor': 'middle',
        class: 'cg-channel-note-sm',
        'data-shutter-status': '2',
      },
      step.shutter2Status,
    ),
  );

  // Persistent containers for tile and outcome marker
  svg.appendChild(svgEl('g', { 'data-replay-tile': 'true' }));
  svg.appendChild(svgEl('g', { 'data-replay-outcome': 'true' }));

  updateReplayChannelSvg(svg, step);
  return svg;
}

/**
 * Updates an existing Replay-the-Fix SVG in-place so the two shutter `<g>` elements
 * and their `.cg-leaf` / `.cg-leaf-seam` children remain mounted and run real CSS transitions.
 */
export function updateReplayChannelSvg(svg: SVGSVGElement, step: ReplayStep): void {
  svg.setAttribute(
    'aria-label',
    `Replay step ${step.index + 1}: ${step.label}. ${step.requestAction} on ${step.requestHost}. Gateway check: ${step.shutter1Status}. Boundary check: ${step.shutter2Status}. Outcome: ${step.outcomeText}.`,
  );

  const shutter1 = svg.querySelector<SVGGElement>('[data-shutter="1"]');
  if (shutter1) {
    shutter1.setAttribute(
      'class',
      step.shutter1Open ? 'cg-shutter is-open' : 'cg-shutter is-closed',
    );
  }
  const shutter2 = svg.querySelector<SVGGElement>('[data-shutter="2"]');
  if (shutter2) {
    shutter2.setAttribute(
      'class',
      step.shutter2Open ? 'cg-shutter is-open' : 'cg-shutter is-closed',
    );
  }

  const st1 = svg.querySelector<SVGTextElement>('[data-shutter-status="1"]');
  if (st1) st1.textContent = step.shutter1Status;
  const st2 = svg.querySelector<SVGTextElement>('[data-shutter-status="2"]');
  if (st2) st2.textContent = step.shutter2Status;

  const tileSlot = svg.querySelector<SVGGElement>('[data-replay-tile="true"]');
  if (tileSlot) {
    const tileX =
      step.outcomeKind === 'pending' || step.outcomeKind === 'denied' || step.outcomeKind === 'uncertain'
        ? 56
        : step.outcomeKind === 'rejected'
          ? 456
          : 790;
    const tileWidth = step.requestAction.length > 26 ? 276 : 230;
    const clampedTileX = tileX + tileWidth > 1072 ? 1072 - tileWidth : tileX;
    tileSlot.replaceChildren(
      buildEngravedTile(
        clampedTileX,
        86,
        tileWidth,
        48,
        step.requestAction,
        step.requestHost,
      ),
    );
  }

  const outcomeSlot = svg.querySelector<SVGGElement>('[data-replay-outcome="true"]');
  if (outcomeSlot) {
    const outcomeX =
      step.outcomeKind === 'verified' ||
      step.outcomeKind === 'reloaded' ||
      step.outcomeKind === 'approved'
        ? 456
        : 786;

    const markKind: 'pass' | 'stop' | 'warn' =
      step.outcomeKind === 'approved' ||
      step.outcomeKind === 'reloaded' ||
      step.outcomeKind === 'verified'
        ? 'pass'
        : step.outcomeKind === 'rejected' || step.outcomeKind === 'denied'
          ? 'stop'
          : 'warn';

    outcomeSlot.replaceChildren(
      buildOutcomeMark(outcomeX, 111, markKind, step.outcomeText),
    );
  }
}
