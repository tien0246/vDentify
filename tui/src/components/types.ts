export type DetailTab = "Activity" | "Result" | "Issues" | "Full Log" | "Summary"
export type FilterValue = "All" | "Running" | "Failed" | "Candidates" | "System" | "Report"

export type WorkUnitGroup = "system" | "candidates" | "report"

export interface WorkUnitItem {
  id: string
  scopeId: string
  prefix: string
  name: string
  description: string
  status: string
  group: WorkUnitGroup
  candidateId?: string
  address?: string
  workflow?: string
  activeOperations?: string
  issueCount?: number
}

export interface GanttRow {
  id: string
  label: string
  group: WorkUnitGroup
  status: string
  startOffsetSeconds: number
  durationSeconds: number
}

export interface LogEntry {
  id: string
  timestamp: string
  kind: string
  name: string
  status: string
  elapsedSeconds?: number
  message?: string
}

export interface ArtifactValue {
  path: string
  value?: unknown
  error?: string
}

export interface ErrorEntry {
  id: string
  timestamp?: string
  scope?: string
  candidate?: string
  stage?: string
  round?: number
  errorType?: string
  message: string
  failureCategory?: string
  checkpointPath?: string
  stackTrace?: string
}
