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
  shutterId?: string,
): SVGGElement {
  const attrs: Record<string, string | number> = {
    class: isOpen ? 'cg-shutter is-open' : 'cg-shutter is-closed',
  };
  if (shutterId) {
    attrs['data-shutter'] = shutterId;
  }
  const g = svgEl('g', attrs);
  const midX = (leftX + rightX) / 2;
  const halfSpan = (rightX - leftX) / 2;
  const pocketDepth = 10;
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
  highlight: { token: string; tone: 'broad' | 'narrow' } | null = null,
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

  const appendActionText = (textX: number, textY: number, anchor: string): void => {
    const textEl = svgEl('text', {
      x: textX,
      y: textY,
      'text-anchor': anchor,
      class: 'cg-tile-action',
    });
    const idx = highlight ? action.lastIndexOf(highlight.token) : -1;
    if (highlight && idx >= 0) {
      const before = action.slice(0, idx);
      const match = action.slice(idx, idx + highlight.token.length);
      const after = action.slice(idx + highlight.token.length);
      if (before) textEl.appendChild(document.createTextNode(before));
      textEl.appendChild(
        svgEl(
          'tspan',
          {
            class: highlight.tone === 'broad' ? 'cg-token-broad' : 'cg-token-narrow',
          },
          match,
        ),
      );
      if (after) textEl.appendChild(document.createTextNode(after));
    } else {
      textEl.textContent = action;
    }
    g.appendChild(textEl);
  };

  if (host) {
    const textX = centered ? x + width / 2 : x + 10;
    const anchor = centered ? 'middle' : 'start';
    appendActionText(textX, y + 20, anchor);
    g.appendChild(
      svgEl(
        'text',
        {
          x: textX,
          y: y + 39,
          'text-anchor': anchor,
          class: 'cg-tile-host',
        },
        host,
      ),
    );
  } else {
    appendActionText(x + width / 2, y + height / 2 + 5, 'middle');
  }
  return g;
}

function buildOutcomeMark(
  x: number,
  y: number,
  kind: 'pass' | 'stop' | 'warn' | 'neutral',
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
  } else if (kind === 'neutral') {
    g.appendChild(
      svgEl('circle', {
        cx: x + 5,
        cy: y - 1,
        r: 3.5,
        class: 'cg-icon-neutral',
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
 * Explicitly labels BOTH lower-lane shutters (Gateway risk check -> status, Team boundary -> status)
 * so the dual-gate architecture is legible in <3 seconds without clicking.
 */
export function buildDesktopSplitGateSvg(
  model: SplitGateViewModel,
  selected: GateSelectionId | null,
  onSelect: (id: GateSelectionId) => void,
): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-desktop',
    viewBox: '0 -12 1120 364',
    role: 'img',
    'aria-label': `Split-Gate Airlock diagram: ${model.requestAction} to ${model.requestHost} forks into OpenShell auto (${model.autoOutcome}) and ClauseGate (Gateway risk check: ${model.gatedShutter1Label}, then Team boundary: ${model.gatedShutter2Label}, ${model.gatedOutcome}).`,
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
    svgEl('text', { x: 376, y: 36, class: 'cg-lane-title' }, 'OpenShell auto'),
  );
  svg.appendChild(
    svgEl('text', { x: 402, y: 204, class: 'cg-lane-title' }, 'ClauseGate'),
  );

  // Shared inlet engraved request piece
  svg.appendChild(
    buildEngravedTile(76, 146, 158, 48, model.requestAction, model.requestHost),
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
      x: 472,
      y: 2,
      width: 440,
      height: 138,
      class: 'cg-hit-area',
    }),
  );
  autoGroup.appendChild(
    svgEl(
      'text',
      { x: 548, y: 20, 'text-anchor': 'middle', class: 'cg-shutter-name' },
      'Gateway risk check',
    ),
  );
  autoGroup.appendChild(buildHorizontalShutter(548, 52, 120, model.autoPassed));
  autoGroup.appendChild(
    buildEngravedTile(590, 62, 158, 48, model.requestAction, model.requestHost),
  );
  autoGroup.appendChild(
    buildOutcomeMark(
      772,
      87,
      model.autoPassed ? 'pass' : 'stop',
      model.autoOutcome,
    ),
  );
  svg.appendChild(autoGroup);

  // Lower lane shutter 1: Gateway risk check -> No new findings
  const gatewayGroup = makeInteractiveGroup(
    'gateway',
    `Inspect Gateway risk check: ${model.gatedShutter1Label}`,
    selected,
    onSelect,
  );
  gatewayGroup.appendChild(
    svgEl('rect', {
      x: 472,
      y: 170,
      width: 164,
      height: 172,
      class: 'cg-hit-area',
    }),
  );
  gatewayGroup.appendChild(
    svgEl(
      'text',
      { x: 548, y: 188, 'text-anchor': 'middle', class: 'cg-shutter-name' },
      'Gateway risk check',
    ),
  );
  gatewayGroup.appendChild(
    buildHorizontalShutter(548, 220, 288, model.gatedShutter1Open),
  );
  gatewayGroup.appendChild(
    svgEl(
      'text',
      { x: 548, y: 330, 'text-anchor': 'middle', class: 'cg-channel-note-sm' },
      model.gatedShutter1Label,
    ),
  );
  svg.appendChild(gatewayGroup);

  // Lower lane shutter 2: Team boundary -> Outside boundary + stopped tile + outcome
  const boundaryGroup = makeInteractiveGroup(
    'boundary',
    `Inspect Team boundary gate: ${model.gatedShutter2Label}, ${model.gatedOutcome}`,
    selected,
    onSelect,
  );
  boundaryGroup.appendChild(
    svgEl('rect', {
      x: 682,
      y: 170,
      width: 356,
      height: 172,
      class: 'cg-hit-area',
    }),
  );
  boundaryGroup.appendChild(
    svgEl(
      'text',
      { x: 876, y: 188, 'text-anchor': 'middle', class: 'cg-shutter-name' },
      'Team boundary',
    ),
  );
  boundaryGroup.appendChild(
    buildEngravedTile(696, 230, 158, 48, model.requestAction, model.requestHost),
  );
  boundaryGroup.appendChild(
    buildHorizontalShutter(876, 220, 288, model.gatedShutter2Open),
  );
  boundaryGroup.appendChild(
    svgEl(
      'text',
      { x: 876, y: 330, 'text-anchor': 'middle', class: 'cg-channel-note-sm' },
      model.gatedShutter2Label,
    ),
  );
  boundaryGroup.appendChild(
    buildOutcomeMark(
      906,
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
 * Labels BOTH ClauseGate shutters (Gateway risk check -> No new findings, Team boundary -> Outside boundary)
 * with >= 13px viewBox text (>= 12.4px rendered at 360px) and zero pocket overflow.
 */
export function buildMobileSplitGateSvg(
  model: SplitGateViewModel,
  selected: GateSelectionId | null,
  onSelect: (id: GateSelectionId) => void,
): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-mobile',
    viewBox: '0 0 344 404',
    role: 'img',
    'aria-label': `Split-Gate Airlock diagram: ${model.requestAction} to ${model.requestHost} forks into OpenShell auto (${model.autoOutcome}) and ClauseGate (Gateway risk check: ${model.gatedShutter1Label}, then Team boundary: ${model.gatedShutter2Label}, ${model.gatedOutcome}).`,
  });

  // Recessed interior channel fill (vertical Y-fork)
  const channelPath = [
    'M 100 6',
    'L 244 6',
    'L 244 70',
    'L 328 112',
    'L 328 394',
    'L 186 394',
    'L 186 124',
    'L 172 110',
    'L 158 124',
    'L 158 394',
    'L 16 394',
    'L 16 112',
    'L 100 70',
    'Z',
  ].join(' ');
  svg.appendChild(svgEl('path', { d: channelPath, class: 'cg-channel-fill' }));

  // Outer left double-wall rail
  svg.appendChild(
    svgEl('path', {
      d: 'M 94 6 L 100 6 L 100 70 L 16 112 L 16 394 L 10 394 L 10 108 L 94 66 Z',
      class: 'cg-wall-band',
    }),
  );

  // Outer right double-wall rail
  svg.appendChild(
    svgEl('path', {
      d: 'M 244 6 L 250 6 L 250 66 L 334 108 L 334 394 L 328 394 L 328 112 L 244 70 Z',
      class: 'cg-wall-band',
    }),
  );

  // Center vertical divider wedge
  svg.appendChild(
    svgEl('path', {
      d: 'M 158 394 L 158 124 L 172 110 L 186 124 L 186 394 L 180 394 L 180 128 L 172 120 L 164 128 L 164 394 Z',
      class: 'cg-wall-band',
    }),
  );

  // Top shared inlet tile
  svg.appendChild(
    buildEngravedTile(106, 12, 132, 48, model.requestAction, model.requestHost, true),
  );

  // Lane titles inside lanes
  svg.appendChild(
    svgEl(
      'text',
      { x: 87, y: 132, 'text-anchor': 'middle', class: 'cg-lane-title-sm' },
      'OpenShell auto',
    ),
  );
  svg.appendChild(
    svgEl(
      'text',
      { x: 257, y: 132, 'text-anchor': 'middle', class: 'cg-lane-title-sm' },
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
    svgEl('rect', { x: 16, y: 142, width: 142, height: 248, class: 'cg-hit-area' }),
  );
  autoGroup.appendChild(
    svgEl(
      'text',
      { x: 87, y: 164, 'text-anchor': 'middle', class: 'cg-channel-note-sm' },
      'Gateway risk check',
    ),
  );
  autoGroup.appendChild(buildVerticalShutter(176, 16, 158, model.autoPassed));
  autoGroup.appendChild(
    buildEngravedTile(26, 214, 122, 48, model.requestAction, model.requestHost, true),
  );
  autoGroup.appendChild(
    buildOutcomeMark(38, 370, model.autoPassed ? 'pass' : 'stop', model.autoOutcome),
  );
  svg.appendChild(autoGroup);

  // Right lane shutter 1: Gateway risk check -> No new findings
  const gatewayGroup = makeInteractiveGroup(
    'gateway',
    `Inspect Gateway risk check: ${model.gatedShutter1Label}`,
    selected,
    onSelect,
  );
  gatewayGroup.appendChild(
    svgEl('rect', { x: 186, y: 142, width: 142, height: 68, class: 'cg-hit-area' }),
  );
  gatewayGroup.appendChild(
    svgEl(
      'text',
      { x: 257, y: 157, 'text-anchor': 'middle', class: 'cg-shutter-name' },
      'Gateway risk check',
    ),
  );
  gatewayGroup.appendChild(
    buildVerticalShutter(176, 186, 328, model.gatedShutter1Open),
  );
  gatewayGroup.appendChild(
    svgEl(
      'text',
      { x: 257, y: 201, 'text-anchor': 'middle', class: 'cg-channel-note-sm' },
      model.gatedShutter1Label,
    ),
  );
  svg.appendChild(gatewayGroup);

  // Right lane shutter 2: Team boundary -> Outside boundary + stopped tile + outcome
  const boundaryGroup = makeInteractiveGroup(
    'boundary',
    `Inspect Team boundary gate: ${model.gatedShutter2Label}, ${model.gatedOutcome}`,
    selected,
    onSelect,
  );
  boundaryGroup.appendChild(
    svgEl('rect', { x: 186, y: 214, width: 142, height: 176, class: 'cg-hit-area' }),
  );
  boundaryGroup.appendChild(
    buildEngravedTile(196, 214, 122, 48, model.requestAction, model.requestHost, true),
  );
  boundaryGroup.appendChild(
    svgEl(
      'text',
      { x: 257, y: 282, 'text-anchor': 'middle', class: 'cg-shutter-name' },
      'Team boundary',
    ),
  );
  boundaryGroup.appendChild(
    buildVerticalShutter(304, 186, 328, model.gatedShutter2Open),
  );
  boundaryGroup.appendChild(
    svgEl(
      'text',
      { x: 257, y: 330, 'text-anchor': 'middle', class: 'cg-channel-note-sm' },
      model.gatedShutter2Label,
    ),
  );
  boundaryGroup.appendChild(
    buildOutcomeMark(
      208,
      370,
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

function resolveReplayTileHighlight(
  step: ReplayStep,
): { token: string; tone: 'broad' | 'narrow' } | null {
  if (!step.highlightToken) return null;
  if (step.index === 2 && step.highlightToken === '*') {
    return { token: '*', tone: 'broad' };
  }
  if (step.index === 3) {
    return { token: step.highlightToken, tone: 'narrow' };
  }
  return null;
}

function resolveReplayMarkKind(step: ReplayStep): 'pass' | 'stop' | 'warn' | 'neutral' {
  if (
    step.outcomeKind === 'approved' ||
    step.outcomeKind === 'reloaded' ||
    step.outcomeKind === 'verified'
  ) {
    return 'pass';
  }
  if (step.outcomeKind === 'rejected' || step.outcomeKind === 'denied') {
    return 'stop';
  }
  if (step.outcomeKind === 'pending') {
    return 'neutral';
  }
  return 'warn';
}

/**
 * Builds the Desktop horizontal Replay-the-Fix SVG cutaway showing the two sequential
 * 2D orthographic shutters opening as the wildcard proposal narrows to one advisory.
 * Outcome ALWAYS renders strictly to the RIGHT of Gate 2 (left-to-right spatial causality).
 */
export function buildReplayChannelSvg(step: ReplayStep): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-replay airlock-svg-desktop',
    viewBox: '0 0 1120 202',
    role: 'img',
  });

  // Recessed single channel
  svg.appendChild(
    svgEl('rect', {
      x: 20,
      y: 64,
      width: 1080,
      height: 76,
      class: 'cg-channel-fill',
    }),
  );
  // Top & bottom double-wall rails
  svg.appendChild(
    svgEl('rect', { x: 20, y: 58, width: 1080, height: 6, class: 'cg-wall-band' }),
  );
  svg.appendChild(
    svgEl('rect', { x: 20, y: 140, width: 1080, height: 6, class: 'cg-wall-band' }),
  );

  // Gate labels above channel
  svg.appendChild(
    svgEl('text', { x: 336, y: 32, 'text-anchor': 'middle', class: 'cg-lane-title' }, 'Gateway risk check'),
  );
  svg.appendChild(
    svgEl('text', { x: 616, y: 32, 'text-anchor': 'middle', class: 'cg-lane-title' }, 'Team boundary'),
  );

  // Persistent shutters (reused in-place by updateReplayChannelSvg)
  svg.appendChild(buildHorizontalShutter(336, 64, 140, step.shutter1Open, '1'));
  svg.appendChild(buildHorizontalShutter(616, 64, 140, step.shutter2Open, '2'));

  // Live shutter status captions below rails
  svg.appendChild(
    svgEl(
      'text',
      {
        x: 336,
        y: 184,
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
        x: 616,
        y: 184,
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
 * Updates an existing Desktop Replay-the-Fix SVG in-place so the two shutter `<g>` elements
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

  const passedBoth =
    step.outcomeKind === 'approved' ||
    step.outcomeKind === 'reloaded' ||
    step.outcomeKind === 'verified';
  const tileHighlight = resolveReplayTileHighlight(step);

  const tileSlot = svg.querySelector<SVGGElement>('[data-replay-tile="true"]');
  if (tileSlot) {
    const tileWidth = step.requestAction.length > 20 ? 280 : 220;
    const tileX = passedBoth
      ? 636
      : step.outcomeKind === 'rejected'
        ? 368
        : 34;
    tileSlot.replaceChildren(
      buildEngravedTile(
        tileX,
        78,
        tileWidth,
        48,
        step.requestAction,
        step.requestHost,
        false,
        tileHighlight,
      ),
    );
  }

  const outcomeSlot = svg.querySelector<SVGGElement>('[data-replay-outcome="true"]');
  if (outcomeSlot) {
    if (step.outcomeKind === 'pending') {
      // Do not place a downstream badge past closed gates before a check outcome occurs
      outcomeSlot.replaceChildren();
    } else {
      const outcomeX = passedBoth
        ? 932
        : step.outcomeKind === 'rejected'
          ? 656
          : 368;
      const markKind = resolveReplayMarkKind(step);
      outcomeSlot.replaceChildren(
        buildOutcomeMark(outcomeX, 102, markKind, step.outcomeText),
      );
    }
  }
}

/**
 * Builds the Mobile vertical Replay-the-Fix SVG cutaway (<720px viewports, >=13px viewBox text).
 * Top-to-bottom spatial causality with persistent shutters updated in-place.
 */
export function buildMobileReplayChannelSvg(step: ReplayStep): SVGSVGElement {
  const svg = svgEl('svg', {
    class: 'airlock-svg airlock-svg-replay-mobile airlock-svg-mobile',
    viewBox: '0 0 344 268',
    role: 'img',
  });

  // Recessed single vertical channel
  svg.appendChild(
    svgEl('rect', {
      x: 16,
      y: 6,
      width: 312,
      height: 256,
      class: 'cg-channel-fill',
    }),
  );
  // Left & right double-wall rails
  svg.appendChild(
    svgEl('rect', { x: 10, y: 6, width: 6, height: 256, class: 'cg-wall-band' }),
  );
  svg.appendChild(
    svgEl('rect', { x: 328, y: 6, width: 6, height: 256, class: 'cg-wall-band' }),
  );

  // Gate 1 header & live status
  svg.appendChild(
    svgEl('text', { x: 28, y: 74, class: 'cg-shutter-name' }, 'Gateway risk check'),
  );
  svg.appendChild(
    svgEl(
      'text',
      {
        x: 316,
        y: 74,
        'text-anchor': 'end',
        class: 'cg-channel-note-sm',
        'data-shutter-status': '1',
      },
      step.shutter1Status,
    ),
  );
  svg.appendChild(buildVerticalShutter(86, 16, 328, step.shutter1Open, '1'));

  // Gate 2 header & live status
  svg.appendChild(
    svgEl('text', { x: 28, y: 158, class: 'cg-shutter-name' }, 'Team boundary'),
  );
  svg.appendChild(
    svgEl(
      'text',
      {
        x: 316,
        y: 158,
        'text-anchor': 'end',
        class: 'cg-channel-note-sm',
        'data-shutter-status': '2',
      },
      step.shutter2Status,
    ),
  );
  svg.appendChild(buildVerticalShutter(170, 16, 328, step.shutter2Open, '2'));

  // Persistent slots for tile & outcome
  svg.appendChild(svgEl('g', { 'data-replay-tile': 'true' }));
  svg.appendChild(svgEl('g', { 'data-replay-outcome': 'true' }));

  updateMobileReplayChannelSvg(svg, step);
  return svg;
}

/**
 * Updates an existing Mobile vertical Replay SVG in-place to preserve shutter transitions.
 */
export function updateMobileReplayChannelSvg(svg: SVGSVGElement, step: ReplayStep): void {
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

  const passedBoth =
    step.outcomeKind === 'approved' ||
    step.outcomeKind === 'reloaded' ||
    step.outcomeKind === 'verified';
  const tileHighlight = resolveReplayTileHighlight(step);

  const tileSlot = svg.querySelector<SVGGElement>('[data-replay-tile="true"]');
  if (tileSlot) {
    const tileY = passedBoth ? 178 : step.outcomeKind === 'rejected' ? 94 : 10;
    tileSlot.replaceChildren(
      buildEngravedTile(
        29,
        tileY,
        286,
        48,
        step.requestAction,
        step.requestHost,
        true,
        tileHighlight,
      ),
    );
  }

  const outcomeSlot = svg.querySelector<SVGGElement>('[data-replay-outcome="true"]');
  if (outcomeSlot) {
    if (step.outcomeKind === 'pending') {
      outcomeSlot.replaceChildren();
    } else {
      const markKind = resolveReplayMarkKind(step);
      const outcomeY =
        passedBoth || step.outcomeKind === 'rejected' ? 248 : 122;
      outcomeSlot.replaceChildren(
        buildOutcomeMark(32, outcomeY, markKind, step.outcomeText),
      );
    }
  }
}
