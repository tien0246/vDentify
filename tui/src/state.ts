import { createStore, type SetStoreFunction } from "solid-js/store";

import type { EventData, EventGroup, EventStatus } from "./protocol";

export type RunStatus = "idle" | EventStatus;
export type ScopeStatus = EventStatus;
export type OperationStatus = "running" | "completed" | "failed";
export type SelectedTab = "logs" | "output" | "errors" | "stream" | "summary";
export type LayoutMode = "wide" | "compact" | "narrow";
export type SelectedScreen = "scopes" | "detail";
export type Dialog = "confirm-stop" | null;

export interface LlmUsageSummary {
  calls: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  cachedPromptTokens: number;
  reasoningTokens: number;
}

export interface RunState {
  runId: string | null;
  status: RunStatus;
  currentPhase: string | null;
  startedAt: string | null;
  completedAt: string | null;
  elapsedSeconds: number;
  beforeBinary: string | null;
  afterBinary: string | null;
  outputDir: string | null;
  candidateTotal: number;
  candidateCompleted: number;
  frontierRound: number | null;
  resultPath: string | null;
  /** Populated once, from the finalization `metrics.updated` event. */
  qualityScore: number | null;
  findingCount: number | null;
  toolCalls: number | null;
  llmUsage: LlmUsageSummary | null;
}

export interface ScopeState {
  id: string;
  parentId: string | null;
  candidateId: string | null;
  group: EventGroup;
  name: string;
  stage: string | null;
  round: number | null;
  frontierRound: number | null;
  status: ScopeStatus;
  createdOrder: number;
  startedAt: string | null;
  completedAt: string | null;
  elapsedSeconds: number;
  operationIds: string[];
  artifactPaths: string[];
  /** path -> `data.artifact_type` from the `artifact.ready` event, e.g.
   * "evidence_bundle" | "candidate_investigation" | "candidate_assessment" |
   * "final_report" — lets the frontend route each file to the right tab
   * instead of showing the same undifferentiated list everywhere. */
  artifactTypes: Record<string, string>;
  errorCount: number;
  warningCount: number;
}

export interface OperationState {
  id: string;
  scopeId: string;
  kind: string;
  name: string;
  status: OperationStatus;
  startedAt: string;
  elapsedSeconds: number;
  message: string;
  details: EventData;
}

export interface CandidateState {
  id: string;
  functionName: string;
  beforeAddress: string;
  afterAddress: string;
  similarity: number | null;
  confidence: number | null;
  origin: "initial" | "frontier";
  order: number;
  frontierRound: number | null;
  status: string;
}

export interface DiagnosticState {
  id: string;
  scopeId: string | null;
  level: "info" | "warning" | "error";
  message: string;
  timestamp: string;
  details: EventData;
  source: "protocol" | "stderr";
}

export interface ViewState {
  selectedScopeId: string | null;
  selectedTab: SelectedTab;
  layoutMode: LayoutMode;
  filter: string;
  sidebarScroll: number;
  detailScrollByScopeAndTab: Record<string, number>;
  selectedScreen: SelectedScreen;
  dialog: Dialog;
  toast: string | null;
  stderrLines: string[];
}

export interface FrontendState {
  run: RunState;
  scopes: Record<string, ScopeState>;
  scopeOrder: string[];
  operations: Record<string, OperationState>;
  candidates: Record<string, CandidateState>;
  candidateOrder: string[];
  diagnostics: DiagnosticState[];
  view: ViewState;
  lastSequence: number | null;
}

export function createInitialState(): FrontendState {
  return {
    run: {
      runId: null,
      status: "idle",
      currentPhase: null,
      startedAt: null,
      completedAt: null,
      elapsedSeconds: 0,
      beforeBinary: null,
      afterBinary: null,
      outputDir: null,
      candidateTotal: 0,
      candidateCompleted: 0,
      frontierRound: null,
      resultPath: null,
      qualityScore: null,
      findingCount: null,
      toolCalls: null,
      llmUsage: null,
    },
    scopes: {},
    scopeOrder: [],
    operations: {},
    candidates: {},
    candidateOrder: [],
    diagnostics: [],
    view: {
      selectedScopeId: null,
      selectedTab: "logs",
      layoutMode: "wide",
      filter: "",
      sidebarScroll: 0,
      detailScrollByScopeAndTab: {},
      selectedScreen: "scopes",
      dialog: null,
      toast: null,
      stderrLines: [],
    },
    lastSequence: null,
  };
}

export interface FrontendStore {
  state: FrontendState;
  setState: SetStoreFunction<FrontendState>;
}

export function createFrontendStore(initial = createInitialState()): FrontendStore {
  const [state, setState] = createStore(initial);
  return { state, setState };
}
