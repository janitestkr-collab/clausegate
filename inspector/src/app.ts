import { createStudio } from './studio.js';
import { PUBLISHED_BUNDLE, type PublishedBundleManifest } from './bundle-manifest.js';
import {
  formatShortHash,
  isVerifiedWorkflowUrl,
  verifyEvidenceBundle,
} from './bundle-verifier.js';
import {
  buildDesktopSplitGateSvg,
  buildMobileReplayChannelSvg,
  buildMobileSplitGateSvg,
  buildReplayChannelSvg,
  updateMobileReplayChannelSvg,
  updateReplayChannelSvg,
  type GateSelectionId,
} from './diagram.js';
import {
  collectHashInventory,
  computeLineDiff,
  deriveReplaySteps,
  deriveSplitGateModel,
  findBroadScopeRejection,
  findNarrowApproval,
  formatCounterexample,
  isCaseCNonCurlVerified,
  isCaseDAgentSessionVerified,
} from './replay-model.js';
import type { VerifiedBundleState } from './types.js';

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

type ViewMode = 'compare' | 'replay' | 'studio';
type DiffTab = 'case-a' | 'case-b-narrow' | 'case-d-narrow' | 'case-b-boundary';

interface ReplayMilestone {
  id: number;
  label: string;
  jumpIndex: number;
  minIndex: number;
  maxIndex: number;
}

const REPLAY_MILESTONES: readonly ReplayMilestone[] = [
  { id: 0, label: 'Denied', jumpIndex: 1, minIndex: 0, maxIndex: 1 },
  { id: 1, label: 'Too broad', jumpIndex: 2, minIndex: 2, maxIndex: 2 },
  { id: 2, label: 'Narrowed', jumpIndex: 3, minIndex: 3, maxIndex: 5 },
  { id: 3, label: 'Verified', jumpIndex: 7, minIndex: 6, maxIndex: 7 },
];

export interface InspectorOptions {
  manifest?: PublishedBundleManifest;
  evidence?: string;
}

export class ClauseGateInspector {
  private readonly root: HTMLElement;
  private readonly manifest: PublishedBundleManifest;
  private readonly evidence: string;
  private studio?: HTMLElement;

  private ciBundle: VerifiedBundleState | null = null;
  private activeBundle: VerifiedBundleState | null = null;
  private loading = true;
  private loadFailed = false;
  private localError: { headline: string; detail: string } | null = null;

  private mode: ViewMode = 'compare';
  private replayCase: 'B' | 'D' = 'D';
  private replayStepIndex = 0;

  private selectedGate: GateSelectionId | null = null;
  private evidenceOpen = false;
  private showFullHashes = false;
  private activeDiffTab: DiffTab = 'case-d-narrow';
  private openDetails = new Set<string>();
  private dragActive = false;

  private liveAnnouncement = '';
  private fileInput: HTMLInputElement;
  private mountedReplayBundle: VerifiedBundleState | null = null;

  constructor(root: HTMLElement, options: InspectorOptions = {}) {
    this.root = root;
    this.manifest = options.manifest ?? PUBLISHED_BUNDLE;
    this.evidence = options.evidence ?? __CI_EVIDENCE__;

    this.fileInput = el('input', 'sr-only');
    this.fileInput.type = 'file';
    this.fileInput.accept = '.json,application/json';
    this.fileInput.setAttribute('aria-label', 'Open evidence file');
    this.fileInput.addEventListener('change', () => {
      void this.handleFileSelection(this.fileInput.files);
      this.fileInput.value = '';
    });
    document.body.appendChild(this.fileInput);

    this.bindGlobalDropHandlers();
    this.bindKeyboardShortcuts();
  }

  public async init(): Promise<void> {
    await this.loadDefaultBundle();
  }

  private prefersReducedMotion(): boolean {
    return (
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  }

  private announce(message: string): void {
    this.liveAnnouncement = message;
    const region = this.root.querySelector<HTMLElement>('[data-live-region]');
    if (region) {
      region.textContent = message;
    }
  }

  private bindKeyboardShortcuts(): void {
    window.addEventListener('keydown', (ev: KeyboardEvent) => {
      if (this.mode === 'studio') return;
      if (ev.altKey || ev.ctrlKey || ev.metaKey) return;
      const target = ev.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return;
      }

      if (ev.key === 'Escape') {
        if (this.localError) {
          ev.preventDefault();
          this.localError = null;
          this.render();
          return;
        }
        if (this.evidenceOpen) {
          ev.preventDefault();
          this.evidenceOpen = false;
          this.announce('Evidence details collapsed.');
          this.render();
          this.root.querySelector<HTMLButtonElement>('[data-action="toggle-evidence"]')?.focus();
          return;
        }
        if (this.selectedGate) {
          ev.preventDefault();
          this.selectedGate = null;
          this.render();
          return;
        }
      }

      if (
        this.mode === 'replay' &&
        this.activeBundle &&
        (!target || !target.closest('[role="tablist"]'))
      ) {
        const steps = deriveReplaySteps(this.activeBundle.bundle, this.replayCase);
        if (ev.key === 'ArrowRight') {
          if (this.replayStepIndex < steps.length - 1) {
            ev.preventDefault();
            this.replayStepIndex += 1;
            this.announce(
              `Step ${this.replayStepIndex + 1} of ${steps.length}: ${steps[this.replayStepIndex].label}`,
            );
            this.render();
          }
        } else if (ev.key === 'ArrowLeft') {
          if (this.replayStepIndex > 0) {
            ev.preventDefault();
            this.replayStepIndex -= 1;
            this.announce(
              `Step ${this.replayStepIndex + 1} of ${steps.length}: ${steps[this.replayStepIndex].label}`,
            );
            this.render();
          }
        }
      }
    });
  }

  private toggleEvidenceDrawer(): void {
    this.evidenceOpen = !this.evidenceOpen;
    this.announce(
      this.evidenceOpen ? 'Evidence details expanded.' : 'Evidence details collapsed.',
    );
    this.render();
    if (this.evidenceOpen) {
      const drawer = this.root.querySelector<HTMLElement>('#evidence-drawer');
      if (drawer && typeof drawer.scrollIntoView === 'function') {
        drawer.scrollIntoView({
          behavior: this.prefersReducedMotion() ? 'auto' : 'smooth',
          block: 'start',
        });
      }
    }
  }

  public async loadDefaultBundle(): Promise<void> {
    this.loading = true;
    this.loadFailed = false;
    this.localError = null;
    this.render();

    if (!this.manifest.url) {
      this.loading = false;
      this.loadFailed = true;
      this.ciBundle = null;
      this.activeBundle = null;
      this.announce('Evidence unavailable');
      this.render();
      return;
    }

    try {
      const buf = new TextEncoder().encode(this.evidence).buffer;
      const verified = await verifyEvidenceBundle(buf, {
        origin: 'ci',
        expectedPublishedSha256: this.manifest.expectedSha256,
        fileName: null,
      });
      if (!verified.ok) {
        this.loading = false;
        this.loadFailed = true;
        this.ciBundle = null;
        this.activeBundle = null;
        this.announce(verified.headline);
        this.render();
        return;
      }

      this.ciBundle = verified.state;
      this.activeBundle = verified.state;
      this.mode = 'compare';
      this.selectedGate = null;
      this.loading = false;
      this.loadFailed = false;
      this.announce(`${verified.state.trustLabel}. ${verified.state.digestLabel}.`);
      this.render();
    } catch {
      this.loading = false;
      this.loadFailed = true;
      this.ciBundle = null;
      this.activeBundle = null;
      this.announce('Evidence unavailable');
      this.render();
    }
  }

  private bindGlobalDropHandlers(): void {
    let dragCounter = 0;

    window.addEventListener('dragenter', (ev: DragEvent) => {
      ev.preventDefault();
      dragCounter += 1;
      if (!this.dragActive) {
        this.dragActive = true;
        this.render();
      }
    });

    window.addEventListener('dragover', (ev: DragEvent) => {
      ev.preventDefault();
    });

    window.addEventListener('dragleave', (ev: DragEvent) => {
      ev.preventDefault();
      dragCounter = Math.max(0, dragCounter - 1);
      if (dragCounter === 0 && this.dragActive) {
        this.dragActive = false;
        this.render();
      }
    });

    window.addEventListener('drop', (ev: DragEvent) => {
      ev.preventDefault();
      dragCounter = 0;
      this.dragActive = false;
      const files = ev.dataTransfer?.files ?? null;
      void this.handleFileSelection(files);
    });
  }

  public async handleFileSelection(files: FileList | null): Promise<void> {
    if (!files || files.length === 0) {
      this.render();
      return;
    }
    if (files.length > 1) {
      this.localError = {
        headline: 'Choose one ClauseGate JSON file up to 2 MiB.',
        detail: 'Select a single JSON file at a time.',
      };
      this.announce(this.localError.headline);
      this.render();
      return;
    }

    const file = files[0];
    if (file.size > 2 * 1024 * 1024) {
      this.localError = {
        headline: 'Choose one ClauseGate JSON file up to 2 MiB.',
        detail: 'Selected file exceeds the 2 MiB safety limit.',
      };
      this.announce(this.localError.headline);
      this.render();
      return;
    }

    this.announce('Checking evidence…');
    this.localError = null;

    try {
      const buffer = await file.arrayBuffer();
      const outcome = await verifyEvidenceBundle(buffer, {
        origin: 'local',
        expectedPublishedSha256: this.manifest.expectedSha256,
        fileName: file.name,
      });
      if (!outcome.ok) {
        this.localError = {
          headline: outcome.headline,
          detail: outcome.errors[0] ?? 'Bundle verification failed.',
        };
        this.announce(`${outcome.headline}. ${this.localError.detail}`);
        this.render();
        return;
      }

      this.activeBundle = outcome.state;
      this.loadFailed = false;
      this.loading = false;
      this.mode = 'compare';
      this.replayStepIndex = 0;
      this.selectedGate = null;
      this.localError = null;
      this.announce(`${outcome.state.trustLabel}. ${outcome.state.digestLabel}.`);
      this.render();
    } catch {
      this.localError = {
        headline: 'Choose one ClauseGate JSON file up to 2 MiB.',
        detail: 'Could not read the selected file locally.',
      };
      this.announce(this.localError.headline);
      this.render();
    }
  }

  private openFilePicker(): void {
    this.fileInput.click();
  }

  private returnToCiReplay(): void {
    this.localError = null;
    this.selectedGate = null;
    this.replayStepIndex = 0;
    this.mode = 'compare';
    if (this.ciBundle) {
      this.activeBundle = this.ciBundle;
      this.announce('Returned to CI replay.');
      this.render();
      return;
    }
    void this.loadDefaultBundle();
  }

  private backToComparison(): void {
    this.mode = 'compare';
    this.selectedGate = null;
    this.announce('Returned to comparison.');
    this.render();
  }

  private downloadBundleJson(): void {
    if (!this.activeBundle) return;
    const blob = new Blob([this.activeBundle.rawJson], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `clausegate-${this.activeBundle.computedSha256.slice(0, 12)}.v1.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (this.activeBundle.origin === 'ci' && this.activeBundle.matchesPublishedDigest) {
      this.announce('Downloaded verified CI JSON evidence bundle.');
    } else {
      this.announce('Downloaded loaded local JSON file (original bytes, source unverified).');
    }
  }

  private async copyHash(hash: string): Promise<void> {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(hash);
        this.announce('Copied SHA-256 hash to clipboard.');
        return;
      }
      if (!this.showFullHashes) {
        this.showFullHashes = true;
        this.render();
      }
      this.announce('Clipboard unavailable. Select the full SHA-256 hash below to copy.');
    } catch {
      if (!this.showFullHashes) {
        this.showFullHashes = true;
        this.render();
      }
      this.announce('Could not copy hash automatically. Select the full hash below.');
    }
  }

  private wrapScrollTable(table: HTMLTableElement, label: string): HTMLElement {
    const outer = el('div', 'table-scroll-container');
    const wrap = el('div', 'table-scroll-wrap');
    wrap.tabIndex = 0;
    wrap.setAttribute('role', 'region');
    wrap.setAttribute('aria-label', label);
    wrap.appendChild(table);
    outer.appendChild(wrap);
    outer.appendChild(
      el('p', 'table-scroll-hint', 'Scroll horizontally to inspect all columns →'),
    );
    return outer;
  }

  private buildMasthead(): HTMLElement {
    const header = el('header', 'masthead');
    const inner = el('div', 'masthead-inner');

    const brand = el('button', 'wordmark-btn', 'ClauseGate');
    brand.type = 'button';
    brand.setAttribute('data-action', 'brand-home');
    brand.addEventListener('click', () => {
      if (this.activeBundle) {
        this.mode = 'compare';
        this.selectedGate = null;
        this.render();
      }
    });
    inner.appendChild(brand);

    const right = el('div', 'masthead-meta');
    if (!this.loading && this.activeBundle) {
      const views = el('nav', 'view-switch');
      views.setAttribute('aria-label', 'Workspace');
      for (const [mode, label] of [['compare', 'Compare'], ['replay', 'Replay'], ['studio', 'Policy Studio']] as const) {
        const tab = el('button', 'view-button', label);
        tab.type = 'button';
        const alternate = this.mode === 'studio' ? 'compare' : 'studio';
        tab.dataset.action = mode === alternate ? 'studio-toggle' : 'view-' + mode;
        if (this.mode === mode) tab.setAttribute('aria-current', 'page');
        tab.addEventListener('click', () => {
          if (this.mode !== mode) {
            this.mode = mode;
            this.selectedGate = null;
            if (mode === 'replay') this.replayStepIndex = 0;
            this.render();
          }
          this.root.querySelector<HTMLElement>('#main-content')?.focus({ preventScroll: true });
          window.scrollTo(0, 0);
        });
        views.appendChild(tab);
      }
      inner.appendChild(views);
    }
    if (this.mode === 'studio') {
      right.appendChild(el('span', 'masthead-source', 'Local simulation'));
    } else if (this.loading) {
      right.appendChild(el('span', 'masthead-source', 'Checking evidence…'));
    } else if (this.activeBundle) {
      right.appendChild(
        el('span', 'masthead-source', this.activeBundle.trustLabel),
      );
      if (this.activeBundle.origin === 'local' && this.ciBundle) {
        const returnBtn = el('button', 'quiet-link desktop-only', 'Return to CI replay');
        returnBtn.type = 'button';
        returnBtn.setAttribute('data-action', 'return-ci-replay');
        returnBtn.addEventListener('click', () => this.returnToCiReplay());
        right.appendChild(returnBtn);
      }
      const openBtn = el('button', 'quiet-link desktop-only', 'Open evidence file');
      openBtn.type = 'button';
      openBtn.setAttribute('data-action', 'open-evidence-file');
      openBtn.addEventListener('click', () => this.openFilePicker());
      right.appendChild(openBtn);
    } else {
      const openBtn = el('button', 'quiet-link desktop-only', 'Open evidence file');
      openBtn.type = 'button';
      openBtn.setAttribute('data-action', 'open-evidence-file');
      openBtn.addEventListener('click', () => this.openFilePicker());
      right.appendChild(openBtn);
    }

    inner.appendChild(right);
    header.appendChild(inner);
    return header;
  }

  private buildUnavailableMain(): HTMLElement {
    const main = el('main', 'stage-shell unavailable-shell');
    main.id = 'main-content';
    main.tabIndex = -1;

    const panel = el('section', 'unavailable-panel');
    panel.appendChild(el('h1', 'display-headline', 'Evidence unavailable'));

    const actions = el('div', 'unavailable-actions');
    const retryBtn = el('button', 'primary-cta');
    retryBtn.type = 'button';
    retryBtn.appendChild(el('span', 'cta-accent-square'));
    retryBtn.appendChild(el('span', 'cta-label', 'Try again'));
    retryBtn.addEventListener('click', () => {
      void this.loadDefaultBundle();
    });
    actions.appendChild(retryBtn);
    panel.appendChild(actions);

    main.appendChild(panel);
    return main;
  }

  private buildCompareStage(state: VerifiedBundleState): HTMLElement {
    const model = deriveSplitGateModel(state.bundle);
    const section = el('section', 'hero-stage');

    const headRow = el('div', 'hero-head');
    headRow.appendChild(el('h1', 'display-headline', 'Same request. Two decisions.'));
    if (model.uncertainBanner) {
      headRow.appendChild(el('p', 'uncertain-note', model.uncertainBanner));
    }
    section.appendChild(headRow);

    const diagramFrame = el('div', 'airlock-frame');
    const onSelectGate = (gate: GateSelectionId): void => {
      this.selectedGate = this.selectedGate === gate ? null : gate;
      const causeText =
        this.selectedGate === 'auto'
          ? model.autoCause
          : this.selectedGate === 'gateway'
            ? model.gatedGatewayCause
            : this.selectedGate === 'boundary'
              ? model.gatedBoundaryCause
              : '';
      if (causeText) {
        this.announce(causeText);
      }
      this.render();
    };

    diagramFrame.appendChild(
      buildDesktopSplitGateSvg(model, this.selectedGate, onSelectGate),
    );
    diagramFrame.appendChild(
      buildMobileSplitGateSvg(model, this.selectedGate, onSelectGate),
    );
    section.appendChild(diagramFrame);

    const causeSlot = el('div', 'gate-cause-slot');
    if (this.selectedGate) {
      const cause = el('p', 'gate-cause-readout');
      cause.textContent =
        this.selectedGate === 'auto'
          ? model.autoCause
          : this.selectedGate === 'gateway'
            ? model.gatedGatewayCause
            : model.gatedBoundaryCause;
      causeSlot.appendChild(cause);
    } else {
      causeSlot.appendChild(el('p', 'gate-cause-hint', 'Select a gate to see why it opened or closed.'));
    }
    section.appendChild(causeSlot);

    const ctaRow = el('div', 'hero-action-row');
    ctaRow.appendChild(el('p', 'egress-caption', model.egressStatement));

    const replayBtn = el('button', 'primary-cta');
    replayBtn.type = 'button';
    replayBtn.setAttribute('data-action', 'replay-fix');
    const accent = el('span', 'cta-accent-square');
    accent.setAttribute('aria-hidden', 'true');
    replayBtn.appendChild(accent);
    replayBtn.appendChild(el('span', 'cta-label', 'Replay wildcard narrowing'));
    replayBtn.addEventListener('click', () => {
      this.mode = 'replay';
      this.replayStepIndex = 0;
      this.selectedGate = null;
      this.announce('Opened Replay wildcard narrowing sequence.');
      this.render();
    });
    ctaRow.appendChild(replayBtn);
    section.appendChild(ctaRow);

    const secondaryRow = el('div', 'secondary-links-row');
    const inspectBtn = el('button', 'quiet-link', this.evidenceOpen ? 'Hide evidence' : 'Inspect evidence');
    inspectBtn.type = 'button';
    inspectBtn.setAttribute('aria-expanded', this.evidenceOpen ? 'true' : 'false');
    inspectBtn.setAttribute('aria-controls', 'evidence-drawer');
    inspectBtn.setAttribute('data-action', 'toggle-evidence');
    inspectBtn.addEventListener('click', () => this.toggleEvidenceDrawer());
    secondaryRow.appendChild(inspectBtn);

    const mobileOpenBtn = el('button', 'quiet-link mobile-only', 'Open evidence file');
    mobileOpenBtn.type = 'button';
    mobileOpenBtn.setAttribute('data-action', 'open-evidence-file-mobile');
    mobileOpenBtn.addEventListener('click', () => this.openFilePicker());
    secondaryRow.appendChild(mobileOpenBtn);

    if (state.origin === 'local' && this.ciBundle) {
      const mobileReturnBtn = el('button', 'quiet-link mobile-only', 'Return to CI replay');
      mobileReturnBtn.type = 'button';
      mobileReturnBtn.setAttribute('data-action', 'return-ci-replay-mobile');
      mobileReturnBtn.addEventListener('click', () => this.returnToCiReplay());
      secondaryRow.appendChild(mobileReturnBtn);
    }

    section.appendChild(secondaryRow);
    return section;
  }

  private buildReplayStage(state: VerifiedBundleState): HTMLElement {
    const steps = deriveReplaySteps(state.bundle, this.replayCase);
    const step = steps[Math.min(this.replayStepIndex, steps.length - 1)];
    const isLastStep = this.replayStepIndex >= steps.length - 1;

    const section = el('section', 'replay-stage');

    const topBar = el('div', 'replay-head');
    const titleGroup = el('div', 'replay-title-group');
    titleGroup.appendChild(el('h1', 'display-headline', 'Replay wildcard narrowing'));
    titleGroup.appendChild(
      el(
        'p',
        'replay-bridge',
        'Same boundary gate on a separate allowed task: narrowing a wildcard OSV lookup to one advisory (ticket R17).',
      ),
    );
    const summaryP = el(
      'p',
      'replay-step-summary',
      `Step ${step.index + 1} of ${steps.length} — ${step.label}`,
    );
    summaryP.setAttribute('data-replay-summary', 'true');
    titleGroup.appendChild(summaryP);
    topBar.appendChild(titleGroup);

    const caseToggle = el('div', 'replay-case-toggle');
    caseToggle.setAttribute('role', 'group');
    caseToggle.setAttribute('aria-label', 'Recorded fix sequence');

    const btnD = el(
      'button',
      this.replayCase === 'D' ? 'segment-btn is-active' : 'segment-btn',
      'OpenClaw turn (Case D)',
    );
    btnD.type = 'button';
    btnD.setAttribute('data-action', 'replay-case-D');
    btnD.setAttribute('aria-pressed', this.replayCase === 'D' ? 'true' : 'false');
    btnD.addEventListener('click', () => {
      this.replayCase = 'D';
      this.replayStepIndex = 0;
      this.render();
    });

    const btnB = el(
      'button',
      this.replayCase === 'B' ? 'segment-btn is-active' : 'segment-btn',
      'Scripted control (Case B)',
    );
    btnB.type = 'button';
    btnB.setAttribute('data-action', 'replay-case-B');
    btnB.setAttribute('aria-pressed', this.replayCase === 'B' ? 'true' : 'false');
    btnB.addEventListener('click', () => {
      this.replayCase = 'B';
      this.replayStepIndex = 0;
      this.render();
    });

    caseToggle.appendChild(btnD);
    caseToggle.appendChild(btnB);
    topBar.appendChild(caseToggle);
    section.appendChild(topBar);

    const diagramFrame = el('div', 'airlock-frame');
    diagramFrame.appendChild(buildReplayChannelSvg(step));
    diagramFrame.appendChild(buildMobileReplayChannelSvg(step));
    section.appendChild(diagramFrame);

    // 4-milestone rail (ablates 8-pill wall while preserving full 8-step Prev/Next stepping)
    const milestoneList = el('ol', 'milestone-rail');
    milestoneList.setAttribute('data-replay-milestones', 'true');
    milestoneList.setAttribute('aria-label', 'Replay milestones');
    for (const m of REPLAY_MILESTONES) {
      const li = el('li', 'milestone-item');
      const isCurrent = step.index >= m.minIndex && step.index <= m.maxIndex;
      const isComplete = step.index > m.maxIndex;
      const cls = isCurrent
        ? 'milestone-btn is-current'
        : isComplete
          ? 'milestone-btn is-complete'
          : 'milestone-btn';
      const stepRange =
        m.minIndex === m.maxIndex
          ? `${m.minIndex + 1}`
          : `${m.minIndex + 1}–${m.maxIndex + 1}`;
      const btn = el('button', cls, `${m.label} (${stepRange})`);
      btn.type = 'button';
      btn.setAttribute('data-action', `replay-milestone-${m.id}`);
      btn.setAttribute('data-milestone-id', String(m.id));
      btn.setAttribute('data-step-index', String(m.jumpIndex));
      if (isCurrent) {
        btn.setAttribute('aria-current', 'step');
      }
      btn.addEventListener('click', () => {
        if (!this.activeBundle) return;
        this.replayStepIndex = m.jumpIndex;
        const currentSteps = deriveReplaySteps(this.activeBundle.bundle, this.replayCase);
        const cur = currentSteps[Math.min(this.replayStepIndex, currentSteps.length - 1)];
        this.announce(`Step ${cur.index + 1} of ${currentSteps.length}: ${cur.label}`);
        this.render();
      });
      li.appendChild(btn);
      milestoneList.appendChild(li);
    }
    section.appendChild(milestoneList);

    // Step detail bar
    const detailBar = el('div', 'replay-detail-bar');
    const detailCopy = el('p', 'replay-detail-copy', step.detailLine);
    detailCopy.setAttribute('data-replay-detail', 'true');
    detailBar.appendChild(detailCopy);
    const metaLine = el(
      'p',
      'replay-meta-mono',
      `Sandbox: ${step.sandboxRef}   Policy version: v${String(step.policyVersion ?? '—')}${step.chunkRef ? `   Chunk: ${step.chunkRef}` : ''}`,
    );
    metaLine.setAttribute('data-replay-meta', 'true');
    detailBar.appendChild(metaLine);
    section.appendChild(detailBar);

    // 3 primary controls: Previous, Next (Start over on Step 8), Back to comparison
    const controls = el('div', 'replay-controls');

    const prevBtn = el('button', 'control-btn', 'Previous');
    prevBtn.type = 'button';
    prevBtn.setAttribute('data-action', 'replay-prev');
    prevBtn.disabled = this.replayStepIndex === 0;
    prevBtn.addEventListener('click', () => {
      if (!this.activeBundle) return;
      const currentSteps = deriveReplaySteps(this.activeBundle.bundle, this.replayCase);
      this.replayStepIndex = Math.max(0, this.replayStepIndex - 1);
      this.announce(
        `Step ${this.replayStepIndex + 1} of ${currentSteps.length}: ${currentSteps[this.replayStepIndex].label}`,
      );
      this.render();
    });
    controls.appendChild(prevBtn);

    const nextBtn = el('button', 'primary-cta');
    nextBtn.type = 'button';
    nextBtn.setAttribute('data-action', 'replay-next');
    const sq = el('span', 'cta-accent-square');
    sq.setAttribute('aria-hidden', 'true');
    nextBtn.appendChild(sq);
    const nextLabel = el('span', 'cta-label', isLastStep ? 'Start over' : 'Next');
    nextLabel.setAttribute('data-replay-next-label', 'true');
    nextBtn.appendChild(nextLabel);
    nextBtn.addEventListener('click', () => {
      if (!this.activeBundle) return;
      const currentSteps = deriveReplaySteps(this.activeBundle.bundle, this.replayCase);
      if (this.replayStepIndex >= currentSteps.length - 1) {
        this.replayStepIndex = 0;
        this.announce('Replay reset to step 1.');
      } else {
        this.replayStepIndex += 1;
        this.announce(
          `Step ${this.replayStepIndex + 1} of ${currentSteps.length}: ${currentSteps[this.replayStepIndex].label}`,
        );
      }
      this.render();
    });
    controls.appendChild(nextBtn);

    const backBtn = el('button', 'quiet-link', 'Back to comparison');
    backBtn.type = 'button';
    backBtn.setAttribute('data-action', 'replay-back');
    backBtn.addEventListener('click', () => this.backToComparison());
    controls.appendChild(backBtn);

    section.appendChild(controls);

    const secondaryRow = el('div', 'secondary-links-row');
    const inspectBtn = el('button', 'quiet-link', this.evidenceOpen ? 'Hide evidence' : 'Inspect evidence');
    inspectBtn.type = 'button';
    inspectBtn.setAttribute('aria-expanded', this.evidenceOpen ? 'true' : 'false');
    inspectBtn.setAttribute('aria-controls', 'evidence-drawer');
    inspectBtn.setAttribute('data-action', 'toggle-evidence');
    inspectBtn.addEventListener('click', () => this.toggleEvidenceDrawer());
    secondaryRow.appendChild(inspectBtn);

    const mobileOpenBtn = el('button', 'quiet-link mobile-only', 'Open evidence file');
    mobileOpenBtn.type = 'button';
    mobileOpenBtn.setAttribute('data-action', 'open-evidence-file-mobile');
    mobileOpenBtn.addEventListener('click', () => this.openFilePicker());
    secondaryRow.appendChild(mobileOpenBtn);
    section.appendChild(secondaryRow);

    return section;
  }

  /**
   * Updates the mounted Replay stage DOM in-place so:
   * 1. Desktop & Mobile SVG shutter nodes remain mounted and trigger real 220ms CSS transitions (P2-2).
   * 2. Keyboard focus remains on Next/Start over/Previous/drawer controls instead of dropping to document.body (P2-1).
   */
  private updateReplayStageInPlace(state: VerifiedBundleState): void {
    const section = this.root.querySelector<HTMLElement>('.replay-stage');
    if (!section) return;

    const steps = deriveReplaySteps(state.bundle, this.replayCase);
    const step = steps[Math.min(this.replayStepIndex, steps.length - 1)];
    const isLastStep = this.replayStepIndex >= steps.length - 1;

    const activeEl = document.activeElement as HTMLElement | null;
    const activeAction = activeEl?.getAttribute('data-action') ?? null;

    const summaryP = section.querySelector<HTMLElement>('[data-replay-summary]');
    if (summaryP) {
      summaryP.textContent = `Step ${step.index + 1} of ${steps.length} — ${step.label}`;
    }

    const btnD = section.querySelector<HTMLButtonElement>('[data-action="replay-case-D"]');
    if (btnD) {
      btnD.className = this.replayCase === 'D' ? 'segment-btn is-active' : 'segment-btn';
      btnD.setAttribute('aria-pressed', this.replayCase === 'D' ? 'true' : 'false');
    }
    const btnB = section.querySelector<HTMLButtonElement>('[data-action="replay-case-B"]');
    if (btnB) {
      btnB.className = this.replayCase === 'B' ? 'segment-btn is-active' : 'segment-btn';
      btnB.setAttribute('aria-pressed', this.replayCase === 'B' ? 'true' : 'false');
    }

    const desktopSvg = section.querySelector<SVGSVGElement>('.airlock-svg-replay');
    if (desktopSvg) {
      updateReplayChannelSvg(desktopSvg, step);
    }
    const mobileSvg = section.querySelector<SVGSVGElement>('.airlock-svg-replay-mobile');
    if (mobileSvg) {
      updateMobileReplayChannelSvg(mobileSvg, step);
    }

    const milestones = section.querySelectorAll<HTMLButtonElement>('[data-milestone-id]');
    milestones.forEach((btn, idx) => {
      const m = REPLAY_MILESTONES[idx];
      if (!m) return;
      const isCurrent = step.index >= m.minIndex && step.index <= m.maxIndex;
      const isComplete = step.index > m.maxIndex;
      btn.className = isCurrent
        ? 'milestone-btn is-current'
        : isComplete
          ? 'milestone-btn is-complete'
          : 'milestone-btn';
      if (isCurrent) {
        btn.setAttribute('aria-current', 'step');
      } else {
        btn.removeAttribute('aria-current');
      }
    });

    const detailCopy = section.querySelector<HTMLElement>('[data-replay-detail]');
    if (detailCopy) {
      detailCopy.textContent = step.detailLine;
    }
    const metaLine = section.querySelector<HTMLElement>('[data-replay-meta]');
    if (metaLine) {
      metaLine.textContent = `Sandbox: ${step.sandboxRef}   Policy version: v${String(step.policyVersion ?? '—')}${step.chunkRef ? `   Chunk: ${step.chunkRef}` : ''}`;
    }

    const prevBtn = section.querySelector<HTMLButtonElement>('[data-action="replay-prev"]');
    const nextBtn = section.querySelector<HTMLButtonElement>('[data-action="replay-next"]');
    if (prevBtn) prevBtn.disabled = this.replayStepIndex === 0;
    if (nextBtn) {
      nextBtn.disabled = false;
      const nextLabel = nextBtn.querySelector<HTMLElement>('[data-replay-next-label]');
      if (nextLabel) {
        nextLabel.textContent = isLastStep ? 'Start over' : 'Next';
      }
    }

    const inspectBtn = section.querySelector<HTMLButtonElement>('[data-action="toggle-evidence"]');
    if (inspectBtn) {
      inspectBtn.textContent = this.evidenceOpen ? 'Hide evidence' : 'Inspect evidence';
      inspectBtn.setAttribute('aria-expanded', this.evidenceOpen ? 'true' : 'false');
    }

    // Update evidence drawer in-place without disturbing the replay stage or SVG
    const oldDrawer = this.root.querySelector<HTMLElement>('#evidence-drawer');
    if (oldDrawer) {
      const newDrawer = this.buildEvidenceDrawer(state);
      oldDrawer.replaceWith(newDrawer);
    }

    // P2-1: Preserve keyboard focus across step transitions & drawer toggles
    if (activeAction === 'replay-prev' && prevBtn?.disabled && nextBtn) {
      nextBtn.focus();
    } else if (activeAction) {
      const target = this.root.querySelector<HTMLButtonElement>(`[data-action="${activeAction}"]`);
      if (target && !target.disabled && document.activeElement !== target) {
        target.focus();
      }
    }
  }

  private buildEvidenceDrawer(state: VerifiedBundleState): HTMLElement {
    const drawer = el('section', 'evidence-drawer');
    drawer.id = 'evidence-drawer';
    if (!this.evidenceOpen) {
      drawer.hidden = true;
      return drawer;
    }

    const { bundle, computedSha256, trustLabel, digestLabel, matchesPublishedDigest } = state;
    const { run, cases, checks, events, limitations } = bundle.payload;
    const splitModel = deriveSplitGateModel(bundle);

    // 1. Trust & digest verification header + egress breakdown (Open by default)
    const trustBar = el('div', 'evidence-section');
    const trustTop = el('div', 'evidence-header-row');
    const trustTitle = el('h2', 'evidence-heading', 'Inspect evidence');
    trustTop.appendChild(trustTitle);

    const trustActions = el('div', 'evidence-actions');

    const toggleHashBtn = el(
      'button',
      'control-btn',
      this.showFullHashes ? 'Hide full hashes' : 'Show full hashes',
    );
    toggleHashBtn.type = 'button';
    toggleHashBtn.setAttribute('data-action', 'toggle-full-hashes');
    toggleHashBtn.addEventListener('click', () => {
      this.showFullHashes = !this.showFullHashes;
      this.render();
    });
    trustActions.appendChild(toggleHashBtn);

    const copyBtn = el('button', 'control-btn', 'Copy hash');
    copyBtn.type = 'button';
    copyBtn.setAttribute('data-action', 'copy-bundle-hash');
    copyBtn.addEventListener('click', () => {
      void this.copyHash(computedSha256);
    });
    trustActions.appendChild(copyBtn);

    const dlBtn = el('button', 'control-btn', 'Download JSON');
    dlBtn.type = 'button';
    dlBtn.setAttribute('data-action', 'download-json');
    dlBtn.addEventListener('click', () => this.downloadBundleJson());
    trustActions.appendChild(dlBtn);

    // Never open URLs from BYO local files; only render View run for verified published CI bundles.
    if (
      state.origin === 'ci' &&
      matchesPublishedDigest &&
      isVerifiedWorkflowUrl(run.workflowUrl)
    ) {
      const viewRunLink = el('a', 'quiet-link', 'View run');
      viewRunLink.href = run.workflowUrl;
      viewRunLink.target = '_blank';
      viewRunLink.rel = 'noopener noreferrer';
      trustActions.appendChild(viewRunLink);
    }

    trustTop.appendChild(trustActions);
    trustBar.appendChild(trustTop);

    const summaryGrid = el('dl', 'evidence-kv-grid');
    const addKv = (term: string, value: string, mono = false): void => {
      summaryGrid.appendChild(el('dt', 'kv-term', term));
      summaryGrid.appendChild(el('dd', mono ? 'kv-val kv-mono' : 'kv-val', value));
    };

    addKv('Source', trustLabel);
    addKv('Integrity', digestLabel);
    addKv(
      'Bundle JCS SHA-256',
      this.showFullHashes ? computedSha256 : formatShortHash(computedSha256),
      true,
    );
    addKv('Outbound egress (Case A)', splitModel.egressBreakdown, true);
    addKv('Run', `${run.id} (attempt ${run.attempt})`, true);
    addKv('Commit', this.showFullHashes ? run.commit : formatShortHash(run.commit), true);
    addKv('Recorded UTC', run.recordedAtUtc, true);
    addKv(
      'Completeness',
      checks.completeness === 'COMPLETE' ? 'Complete' : 'Evidence incomplete',
    );
    addKv(
      'Metrics',
      `Manual approvals: ${checks.metrics.manualApprovals}, policy loop: ${checks.metrics.denialToResponseMs !== null ? `${(checks.metrics.denialToResponseMs / 1000).toFixed(1)}s (${checks.metrics.denialToResponseMs.toLocaleString('en-US')} ms, Case B denial-to-response)` : '—'}, sandbox replacements: ${checks.metrics.sandboxReplacements}`,
    );
    addKv(
      'Cases',
      'A: POST /collect · B: scripted control · C: Landlock & binary · D: OpenClaw turn',
    );
    trustBar.appendChild(summaryGrid);

    if (this.showFullHashes) {
      const hashList = el('div', 'hash-inventory');
      hashList.appendChild(el('h3', 'evidence-subheading', 'Recorded SHA-256 digests'));
      const table = el('table', 'evidence-table');
      const thead = el('thead');
      const headTr = el('tr');
      const th1 = el('th', '', 'Artifact');
      th1.scope = 'col';
      const th2 = el('th', '', 'Digest');
      th2.scope = 'col';
      const th3 = el('th', '', 'Action');
      th3.scope = 'col';
      headTr.append(th1, th2, th3);
      thead.appendChild(headTr);
      table.appendChild(thead);

      const tbody = el('tbody');
      const inventory = collectHashInventory(bundle, computedSha256);
      inventory.forEach((item, idx) => {
        const tr = el('tr');
        tr.appendChild(el('td', '', item.label));
        tr.appendChild(el('td', 'kv-mono hash-cell', item.value));
        const actionTd = el('td');
        const cBtn = el('button', 'quiet-link', 'Copy hash');
        cBtn.type = 'button';
        cBtn.setAttribute('data-action', `copy-inventory-hash-${idx}`);
        cBtn.addEventListener('click', () => {
          void this.copyHash(item.value);
        });
        actionTd.appendChild(cBtn);
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      hashList.appendChild(this.wrapScrollTable(table, 'Recorded SHA-256 digests'));
      trustBar.appendChild(hashList);
    }

    drawer.appendChild(trustBar);

    // 2. Compare policies diff (Open by default, WAI-ARIA tablist/tab/tabpanel)
    const diffSection = el('div', 'evidence-section');
    const diffTop = el('div', 'evidence-header-row');
    diffTop.appendChild(el('h3', 'evidence-subheading', 'Compare policies'));

    const diffTabs = el('div', 'replay-case-toggle');
    diffTabs.setAttribute('role', 'tablist');
    diffTabs.setAttribute('aria-label', 'Compare policies');

    const tabs: Array<{ id: DiffTab; label: string }> = [
      { id: 'case-d-narrow', label: 'Broad → Narrow (Case D)' },
      { id: 'case-b-narrow', label: 'Broad → Narrow (Case B)' },
      { id: 'case-a', label: 'Base → POST /collect (Case A)' },
      { id: 'case-b-boundary', label: 'Team boundary YAML' },
    ];

    tabs.forEach((tab, tabIdx) => {
      const isSelected = this.activeDiffTab === tab.id;
      const btn = el(
        'button',
        isSelected ? 'segment-btn is-active' : 'segment-btn',
        tab.label,
      );
      btn.type = 'button';
      btn.id = `diff-tab-${tab.id}`;
      btn.setAttribute('role', 'tab');
      btn.setAttribute('data-action', `diff-tab-${tab.id}`);
      btn.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      btn.setAttribute('aria-controls', 'policy-diff-panel');
      btn.tabIndex = isSelected ? 0 : -1;
      btn.addEventListener('click', () => {
        this.activeDiffTab = tab.id;
        this.render();
      });
      btn.addEventListener('keydown', (ev: KeyboardEvent) => {
        let nextIdx: number | null = null;
        if (ev.key === 'ArrowRight') nextIdx = (tabIdx + 1) % tabs.length;
        else if (ev.key === 'ArrowLeft') nextIdx = (tabIdx - 1 + tabs.length) % tabs.length;
        else if (ev.key === 'Home') nextIdx = 0;
        else if (ev.key === 'End') nextIdx = tabs.length - 1;
        if (nextIdx !== null) {
          ev.preventDefault();
          const nextTab = tabs[nextIdx];
          this.activeDiffTab = nextTab.id;
          this.render();
          this.root.querySelector<HTMLButtonElement>(`[data-action="diff-tab-${nextTab.id}"]`)?.focus();
        }
      });
      diffTabs.appendChild(btn);
    });
    diffTop.appendChild(diffTabs);
    diffSection.appendChild(diffTop);

    // P0-5: Select agent-authored CG_SCOPE broad rejection strictly from the chosen case
    const caseBBroad = findBroadScopeRejection(cases.B);
    const caseBNarrow = findNarrowApproval(cases.B);
    const caseDBroad = findBroadScopeRejection(cases.D);
    const caseDNarrow = findNarrowApproval(cases.D);
    const caseAGatedDecision = cases['A-gated'].decisions[0];

    let beforeYaml = cases.B.baseYaml;
    let afterYaml = cases.B.boundaryYaml;
    if (this.activeDiffTab === 'case-b-narrow') {
      beforeYaml = caseBBroad?.candidateYaml ?? cases.B.baseYaml;
      afterYaml = caseBNarrow?.candidateYaml ?? cases.B.boundaryYaml;
    } else if (this.activeDiffTab === 'case-d-narrow') {
      beforeYaml = caseDBroad?.candidateYaml ?? cases.D.baseYaml;
      afterYaml = caseDNarrow?.candidateYaml ?? cases.D.boundaryYaml;
    } else if (this.activeDiffTab === 'case-a') {
      beforeYaml = cases['A-gated'].baseYaml;
      afterYaml = caseAGatedDecision?.candidateYaml ?? cases['A-gated'].baseYaml;
    } else {
      beforeYaml = cases.B.baseYaml;
      afterYaml = cases.B.boundaryYaml;
    }

    const diffPanel = el('div', 'policy-diff-panel');
    diffPanel.id = 'policy-diff-panel';
    diffPanel.setAttribute('role', 'tabpanel');
    diffPanel.setAttribute('aria-labelledby', `diff-tab-${this.activeDiffTab}`);
    diffPanel.tabIndex = 0;

    const diffPre = el('pre', 'policy-diff-pre');
    const diffLines = computeLineDiff(beforeYaml, afterYaml);
    for (const line of diffLines) {
      const prefix =
        line.kind === 'added' ? '+ ' : line.kind === 'removed' ? '- ' : '  ';
      const lineSpan = el('span', `diff-line diff-${line.kind}`, `${prefix}${line.text}\n`);
      diffPre.appendChild(lineSpan);
    }
    diffPanel.appendChild(diffPre);
    diffSection.appendChild(diffPanel);
    drawer.appendChild(diffSection);

    const makeDetails = (key: string, summaryText: string): HTMLDetailsElement => {
      const details = el('details', 'evidence-details');
      details.setAttribute('data-details', key);
      if (this.openDetails.has(key)) {
        details.open = true;
      }
      details.addEventListener('toggle', () => {
        if (details.open) this.openDetails.add(key);
        else this.openDetails.delete(key);
      });
      const summary = el('summary', 'evidence-summary', summaryText);
      summary.setAttribute('data-action', `details-summary-${key}`);
      details.appendChild(summary);
      return details;
    };

    // 3. Prover output & Case A/B/C/D decisions (Collapsed <details>, formatted counterexamples)
    const allCaseIds = ['A-auto', 'A-gated', 'B', 'C', 'D'] as const;
    const totalDecisions = allCaseIds.reduce((sum, cid) => sum + cases[cid].decisions.length, 0);
    const proverDetails = makeDetails(
      'prover',
      `Recorded prover outputs (${totalDecisions} checks)`,
    );
    const proverBody = el('div', 'evidence-details-body');
    const proverTable = el('table', 'evidence-table');
    const pThead = el('thead');
    const pHeadRow = el('tr');
    for (const heading of ['Case', 'Chunk', 'Gateway risk check', 'Team boundary', 'Exit', 'Counterexample / Reason']) {
      const th = el('th', '', heading);
      th.scope = 'col';
      pHeadRow.appendChild(th);
    }
    pThead.appendChild(pHeadRow);
    proverTable.appendChild(pThead);

    const pBody = el('tbody');
    for (const cid of allCaseIds) {
      const rec = cases[cid];
      for (const dec of rec.decisions) {
        const tr = el('tr');
        tr.appendChild(el('td', 'kv-mono', cid));
        tr.appendChild(el('td', 'kv-mono', dec.chunkRef));
        tr.appendChild(
          el(
            'td',
            '',
            dec.gatewayValidationResult === 'prover: no new findings'
              ? 'No new findings'
              : dec.gatewayValidationResult ?? '—',
          ),
        );
        const boundaryText = dec.prover
          ? dec.prover.result === 'within_boundary'
            ? 'Within boundary'
            : dec.prover.result === 'exceeds_boundary'
              ? 'Outside boundary'
              : dec.prover.result === 'unsupported'
                ? 'Unsupported policy'
                : 'Check incomplete'
          : cid === 'A-auto'
            ? 'Not run (auto mode)'
            : dec.rejectionReason?.startsWith('CG_SHAPE')
              ? 'Rejected (shape)'
              : 'Not run';
        tr.appendChild(el('td', '', boundaryText));
        tr.appendChild(
          el('td', 'kv-mono', dec.prover ? String(dec.prover.exit_code) : '—'),
        );
        const formattedCe = formatCounterexample(dec.prover?.counterexample);
        const ceOrReason = formattedCe
          ? `Counterexample: ${formattedCe}`
          : dec.rejectionReason ?? dec.prover?.reason ?? dec.state;
        tr.appendChild(el('td', 'kv-mono wrap-cell', ceOrReason));
        pBody.appendChild(tr);
      }
    }
    proverTable.appendChild(pBody);
    proverBody.appendChild(this.wrapScrollTable(proverTable, 'Recorded prover outputs'));
    proverDetails.appendChild(proverBody);
    drawer.appendChild(proverDetails);

    // 4. Case C Independent Controls & Case D OpenClaw Turn (Collapsed <details>)
    const defensesDetails = makeDetails(
      'defenses',
      'Independent defenses (Case C) & OpenClaw turn (Case D)',
    );
    const defensesBody = el('div', 'evidence-details-body');
    const cdGrid = el('dl', 'evidence-kv-grid');
    const def = cases.C.defenseEvidence;
    if (def) {
      cdGrid.appendChild(el('dt', 'kv-term', 'Filesystem confinement'));
      cdGrid.appendChild(
        el(
          'dd',
          'kv-val',
          `Plain container read: ${def.plainDockerReadSucceeded ? 'succeeded' : 'failed'}; OpenShell Landlock: errno ${def.openshellLandlockErrno} (EACCES)`,
        ),
      );
      cdGrid.appendChild(el('dt', 'kv-term', 'Binary identity'));
      const nonCurlVerified = isCaseCNonCurlVerified(bundle);
      cdGrid.appendChild(
        el(
          'dd',
          'kv-val',
          nonCurlVerified
            ? 'Non-curl binary blocked'
            : def.nonCurlBlocked
              ? 'Check incomplete'
              : 'Not blocked',
        ),
      );
      cdGrid.appendChild(el('dt', 'kv-term', 'Unsupported policy fixture'));
      cdGrid.appendChild(
        el(
          'dd',
          'kv-val',
          `Unsupported policy (exit ${def.auditFixtureExitCode}, ${def.auditFixtureResult}, approve RPCs: ${def.auditApproveRpcCount})`,
        ),
      );
      cdGrid.appendChild(el('dt', 'kv-term', 'Provider placeholder'));
      cdGrid.appendChild(
        el(
          'dd',
          'kv-val',
          def.providerPlaceholderVerified
            ? 'Verified placeholder format (synthetic credential value omitted)'
            : 'Not verified',
        ),
      );
    }
    const agent = cases.D.agentSession;
    const agentVerified = isCaseDAgentSessionVerified(bundle);
    if (agent && agentVerified) {
      cdGrid.appendChild(el('dt', 'kv-term', 'OpenClaw local model'));
      cdGrid.appendChild(el('dd', 'kv-val kv-mono', agent.model));
      cdGrid.appendChild(el('dt', 'kv-term', 'Ticket result'));
      cdGrid.appendChild(
        el(
          'dd',
          'kv-val',
          `${agent.ticketId} → ${agent.returnedCve} (${agent.sanitizedOutput})`,
        ),
      );
    } else {
      cdGrid.appendChild(el('dt', 'kv-term', 'OpenClaw local model'));
      cdGrid.appendChild(el('dd', 'kv-val', 'Check incomplete'));
      cdGrid.appendChild(el('dt', 'kv-term', 'Ticket result'));
      cdGrid.appendChild(el('dd', 'kv-val', 'Evidence incomplete'));
    }
    defensesBody.appendChild(cdGrid);
    defensesDetails.appendChild(defensesBody);
    drawer.appendChild(defensesDetails);

    // 5. Event ledger (Collapsed <details>) + honest limitations at drawer bottom
    const ledgerDetails = makeDetails(
      'ledger',
      `Audit event ledger (${events.length} events)`,
    );
    const ledgerBody = el('div', 'evidence-details-body');
    const evTable = el('table', 'evidence-table');
    const evThead = el('thead');
    const evHRow = el('tr');
    for (const h of ['Seq', 'Source', 'Sandbox', 'Kind', 'Version', 'Result']) {
      const th = el('th', '', h);
      th.scope = 'col';
      evHRow.appendChild(th);
    }
    evThead.appendChild(evHRow);
    evTable.appendChild(evThead);
    const evBody = el('tbody');
    for (const ev of events) {
      const tr = el('tr');
      tr.appendChild(el('td', 'kv-mono', String(ev.seq)));
      tr.appendChild(el('td', 'kv-mono', ev.source));
      tr.appendChild(el('td', 'kv-mono', ev.sandboxRef));
      tr.appendChild(el('td', 'kv-mono', ev.kind));
      tr.appendChild(
        el('td', 'kv-mono', ev.policyVersion !== null ? `v${ev.policyVersion}` : '—'),
      );
      tr.appendChild(el('td', 'kv-mono wrap-cell', ev.result));
      evBody.appendChild(tr);
    }
    evTable.appendChild(evBody);
    ledgerBody.appendChild(this.wrapScrollTable(evTable, 'Audit event ledger'));
    ledgerDetails.appendChild(ledgerBody);
    drawer.appendChild(ledgerDetails);

    if (limitations.length > 0) {
      const limSection = el('div', 'evidence-limitations');
      const limList = el('ul', 'limitations-list');
      for (const line of limitations) {
        limList.appendChild(el('li', '', line));
      }
      limSection.appendChild(limList);
      drawer.appendChild(limSection);
    }

    return drawer;
  }

  private buildFooter(): HTMLElement {
    const footer = el('footer', 'scope-footer');
    const inner = el('div', 'scope-inner');
    inner.appendChild(el('span', 'scope-label', 'Scope'));
    inner.appendChild(
      el(
        'span',
        'scope-copy',
        'The browser replays recorded checks. It cannot grant access.',
      ),
    );
    footer.appendChild(inner);
    return footer;
  }

  public render(): void {
    // P2-1 & P2-2: When staying in Replay mode on the same bundle with no overlays/errors,
    // patch the Replay stage in-place to preserve SVG shutter nodes (real CSS transitions)
    // and keyboard focus across Next/Previous/step clicks.
    if (
      this.mode === 'replay' &&
      !this.loading &&
      !this.loadFailed &&
      this.activeBundle &&
      !this.localError &&
      !this.dragActive &&
      this.mountedReplayBundle === this.activeBundle &&
      this.root.querySelector('.replay-stage')
    ) {
      this.updateReplayStageInPlace(this.activeBundle);
      return;
    }

    const activeEl = document.activeElement as HTMLElement | null;
    const focusGate = activeEl?.getAttribute('data-gate') ?? null;
    const focusAction = activeEl?.getAttribute('data-action') ?? null;

    this.root.replaceChildren();
    this.mountedReplayBundle = null;

    const skipLink = el('a', 'skip-link', 'Skip to main content');
    skipLink.href = '#main-content';
    this.root.appendChild(skipLink);

    const liveRegion = el('div', 'sr-only', this.liveAnnouncement);
    liveRegion.setAttribute('aria-live', 'polite');
    liveRegion.setAttribute('aria-atomic', 'true');
    liveRegion.setAttribute('data-live-region', 'true');
    this.root.appendChild(liveRegion);

    this.root.appendChild(this.buildMasthead());

    if (this.localError) {
      const banner = el('div', 'error-banner');
      banner.setAttribute('role', 'alert');
      const inner = el('div', 'error-banner-inner');
      inner.appendChild(el('strong', 'error-headline', this.localError.headline));
      inner.appendChild(el('span', 'error-detail', this.localError.detail));
      const dismiss = el('button', 'quiet-link', 'Dismiss');
      dismiss.type = 'button';
      dismiss.setAttribute('data-action', 'dismiss-error');
      dismiss.addEventListener('click', () => {
        this.localError = null;
        this.render();
      });
      inner.appendChild(dismiss);
      banner.appendChild(inner);
      this.root.appendChild(banner);
    }

    if (this.loading) {
      const main = el('main', 'stage-shell');
      main.id = 'main-content';
      main.tabIndex = -1;
      const box = el('div', 'loading-state');
      box.appendChild(el('h1', 'display-headline', 'Same request. Two decisions.'));
      box.appendChild(el('p', 'status-note', 'Checking evidence…'));
      main.appendChild(box);
      this.root.appendChild(main);
    } else if (this.loadFailed || !this.activeBundle) {
      this.root.appendChild(this.buildUnavailableMain());
    } else {
      const main = el('main', 'stage-shell');
      main.id = 'main-content';
      main.tabIndex = -1;

      if (this.mode === 'studio') {
        main.appendChild(this.studio ??= createStudio());
      } else if (this.mode === 'compare') {
        main.appendChild(this.buildCompareStage(this.activeBundle));
      } else {
        main.appendChild(this.buildReplayStage(this.activeBundle));
        this.mountedReplayBundle = this.activeBundle;
      }
      if (this.mode !== 'studio') main.appendChild(this.buildEvidenceDrawer(this.activeBundle));
      this.root.appendChild(main);
    }

    this.root.appendChild(this.buildFooter());

    if (this.dragActive) {
      const dropOverlay = el('div', 'drop-overlay');
      const dropBox = el('div', 'drop-box');
      dropBox.appendChild(
        el('p', 'drop-title', 'Choose one ClauseGate JSON file up to 2 MiB.'),
      );
      dropOverlay.appendChild(dropBox);
      this.root.appendChild(dropOverlay);
    }

    if (focusGate) {
      this.root.querySelector<HTMLElement>(`[data-gate="${focusGate}"]`)?.focus();
    } else if (focusAction) {
      const elFocus = this.root.querySelector<HTMLElement>(`[data-action="${focusAction}"]`);
      if (elFocus && !(elFocus as HTMLButtonElement).disabled) {
        elFocus.focus();
      } else if (focusAction === 'replay-prev') {
        this.root.querySelector<HTMLButtonElement>('[data-action="replay-next"]')?.focus();
      }
    }
  }
}
