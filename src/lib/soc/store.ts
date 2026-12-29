import { create } from "zustand";
import { persist } from "zustand/middleware";
import { analyze } from "./analyze.ts";
import { defaultScenario, scenarios } from "./scenarios.ts";
import type { Analysis, CaseEdit, CaseStatus } from "./types.ts";

export type DeskView = "floor" | "lab" | "ingest" | "rules" | "queue" | "cases" | "hunt" | "report";

export interface ReportDraft {
  name: string;
  why: string;
  learned: string;
  challenges: string;
}

export const defaultReport: ReportDraft = {
  name: "",
  why: "I chose the advanced defensive project because Week 6 should show how a defender thinks, not just another scanner. I wanted a pipeline I could explain: raw logs become one schema, rules decide what is suspicious, and a person receives a case with evidence and a response.",
  learned: "Normalization matters more than any single rule, because SSH, Windows, and web logs do not agree until you force them into one shape. Thresholds need a time window. Beaconing is regular timing, not merely repeated connections. A quiet day has to be part of the test, or every rule looks clever.",
  challenges: "The beacon rule wanted to fire on ordinary retries, so it asks for six connections, a gap between 20 and 180 seconds, and very low jitter. The bastion and the workstation only joined into one case after the asset list linked a hostname to its address. Keeping Quiet Monday at zero alerts meant checking benign typos against every rule, not only the attack captures.",
};

interface DeskState extends Analysis {
  view: DeskView;
  draft: string;
  committed: string;
  sourceName: string;
  scenarioId: string | null;
  disabledRules: string[];
  caseEdits: CaseEdit[];
  selectedCaseId: string | null;
  hunt: string;
  report: ReportDraft;
  setView: (view: DeskView) => void;
  setHunt: (hunt: string) => void;
  setDraft: (draft: string) => void;
  loadScenario: (id: string) => void;
  loadCapture: (name: string, raw: string) => void;
  run: () => void;
  toggleRule: (id: string) => void;
  selectCase: (id: string) => void;
  setStatus: (id: string, status: CaseStatus) => void;
  setNotes: (id: string, notes: string) => void;
  toggleCheck: (caseId: string, checkId: string) => void;
  setReport: (patch: Partial<ReportDraft>) => void;
  resetLab: () => void;
}

function editsFrom(analysis: Analysis): CaseEdit[] {
  return analysis.cases.map((item) => ({
    id: item.id,
    status: item.status,
    notes: item.notes,
    done: item.checklist.filter((check) => check.done).map((check) => check.id),
  }));
}

function materialize(
  committed: string,
  sourceName: string,
  scenarioId: string | null,
  disabled: string[],
  edits: CaseEdit[],
  selected: string | null,
  draft: string,
): Pick<
  DeskState,
  | "events"
  | "parseErrors"
  | "alerts"
  | "cases"
  | "lineCount"
  | "draft"
  | "committed"
  | "sourceName"
  | "scenarioId"
  | "disabledRules"
  | "caseEdits"
  | "selectedCaseId"
> {
  const analysis = analyze(committed, disabled, edits);
  const selectedCaseId = analysis.cases.some((item) => item.id === selected)
    ? selected
    : (analysis.cases[0]?.id ?? null);
  return {
    ...analysis,
    draft,
    committed,
    sourceName,
    scenarioId,
    disabledRules: disabled,
    caseEdits: editsFrom(analysis),
    selectedCaseId,
  };
}

const seeded = materialize(
  defaultScenario.raw,
  defaultScenario.name,
  defaultScenario.id,
  [],
  [],
  null,
  defaultScenario.raw,
);

function patchEdit(edits: CaseEdit[], id: string, patch: Partial<CaseEdit>): CaseEdit[] {
  if (!edits.some((edit) => edit.id === id)) {
    return [...edits, { id, status: "new", notes: "", done: [], ...patch }];
  }
  return edits.map((edit) => (edit.id === id ? { ...edit, ...patch } : edit));
}

export const useDesk = create<DeskState>()(
  persist(
    (set, get) => ({
      ...seeded,
      view: "floor",
      hunt: "",
      report: defaultReport,
      setView: (view) => set({ view }),
      setHunt: (hunt) => set({ hunt }),
      setDraft: (draft) => set({ draft }),
      loadScenario: (id) => {
        const scenario = scenarios.find((item) => item.id === id);
        if (!scenario) return;
        const state = get();
        set(
          materialize(
            scenario.raw,
            scenario.name,
            scenario.id,
            state.disabledRules,
            state.caseEdits,
            state.selectedCaseId,
            scenario.raw,
          ),
        );
      },
      loadCapture: (name, raw) => {
        const state = get();
        const matched = scenarios.find((item) => item.raw === raw && item.name === name);
        set(
          materialize(
            raw,
            name,
            matched?.id ?? null,
            state.disabledRules,
            state.caseEdits,
            null,
            raw,
          ),
        );
      },
      run: () => {
        const state = get();
        const matched = scenarios.find((item) => item.raw === state.draft);
        set(
          materialize(
            state.draft,
            matched?.name ?? "Custom capture",
            matched?.id ?? null,
            state.disabledRules,
            state.caseEdits,
            state.selectedCaseId,
            state.draft,
          ),
        );
      },
      toggleRule: (id) => {
        const state = get();
        const disabled = state.disabledRules.includes(id)
          ? state.disabledRules.filter((ruleId) => ruleId !== id)
          : [...state.disabledRules, id];
        set(
          materialize(
            state.committed,
            state.sourceName,
            state.scenarioId,
            disabled,
            state.caseEdits,
            state.selectedCaseId,
            state.draft,
          ),
        );
      },
      selectCase: (id) => set({ selectedCaseId: id, view: "cases" }),
      setStatus: (id, status) =>
        set((state) => ({
          cases: state.cases.map((item) => (item.id === id ? { ...item, status } : item)),
          caseEdits: patchEdit(state.caseEdits, id, { status }),
        })),
      setNotes: (id, notes) =>
        set((state) => ({
          cases: state.cases.map((item) => (item.id === id ? { ...item, notes } : item)),
          caseEdits: patchEdit(state.caseEdits, id, { notes }),
        })),
      toggleCheck: (caseId, checkId) =>
        set((state) => {
          const current = state.cases.find((item) => item.id === caseId);
          const done =
            current?.checklist.map((check) =>
              check.id === checkId ? { ...check, done: !check.done } : check,
            ) ?? [];
          return {
            cases: state.cases.map((item) => (item.id === caseId ? { ...item, checklist: done } : item)),
            caseEdits: patchEdit(state.caseEdits, caseId, {
              done: done.filter((check) => check.done).map((check) => check.id),
            }),
          };
        }),
      setReport: (patch) => set((state) => ({ report: { ...state.report, ...patch } })),
      resetLab: () =>
        set(
          materialize(
            defaultScenario.raw,
            defaultScenario.name,
            defaultScenario.id,
            [],
            [],
            null,
            defaultScenario.raw,
          ),
        ),
    }),
    {
      name: "meridian-desk",
      skipHydration: true,
      partialize: (state) => ({
        view: state.view,
        draft: state.draft,
        committed: state.committed,
        sourceName: state.sourceName,
        scenarioId: state.scenarioId,
        disabledRules: state.disabledRules,
        caseEdits: state.caseEdits,
        selectedCaseId: state.selectedCaseId,
        report: state.report,
      }),
      onRehydrateStorage: () => (state) => {
        if (!state?.committed) return;
        useDesk.setState(
          materialize(
            state.committed,
            state.sourceName,
            state.scenarioId,
            state.disabledRules ?? [],
            state.caseEdits ?? [],
            state.selectedCaseId,
            state.draft || state.committed,
          ),
        );
      },
    },
  ),
);
