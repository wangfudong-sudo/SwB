import { useQuery } from "@tanstack/react-query"
import { Ban, Check, CircleAlert, Clock, LoaderCircle, Pause, RefreshCw } from "lucide-react"
import { Link, useSearchParams } from "react-router-dom"
import { usePageTitle } from "@/app/page-title"
import { DataState } from "@/components/data-state"
import { Time } from "@/components/time"
import { Button } from "@/components/ui/button"
import { isObject, requestJson } from "@/lib/api"
import { cn } from "@/lib/utils"

const statuses = {
  queued: { label: "Queued", Icon: Clock, color: "text-muted-foreground" },
  working: { label: "Working", Icon: LoaderCircle, color: "text-cord-intake" },
  blocked: { label: "Blocked", Icon: Pause, color: "text-foreground" },
  done: { label: "Done", Icon: Check, color: "text-cord-route" },
  failed: { label: "Failed", Icon: CircleAlert, color: "text-destructive" },
  cancelled: { label: "Cancelled", Icon: Ban, color: "text-muted-foreground" },
}

type TaskState = keyof typeof statuses
type Task = {
  id: string
  handle: string
  agent: string
  state: TaskState
  progress: string | null
  created_at: string | null
  updated_at: string | null
}

function isTaskState(value: unknown): value is TaskState {
  return typeof value === "string" && Object.hasOwn(statuses, value)
}

function isTask(value: unknown): value is Task {
  return isObject(value) && isTaskState(value.state)
    && [value.id, value.handle, value.agent].every((field) => typeof field === "string")
    && [value.progress, value.created_at, value.updated_at].every((field) => field === null || typeof field === "string")
}

function isTaskList(value: unknown): value is { tasks: Task[] } {
  return isObject(value) && Array.isArray(value.tasks) && value.tasks.every(isTask)
}

const headingClass = "py-2 pr-3 font-medium"

export function TasksPage() {
  usePageTitle("Tasks")
  const [params, setParams] = useSearchParams()
  const filter = params.get("state")
  const state = isTaskState(filter) ? filter : ""
  const tasks = useQuery({
    queryKey: ["tasks", state],
    queryFn: ({ signal }) => {
      const query = new URLSearchParams({ limit: "50" })
      if (state) query.set("state", state)
      return requestJson(`/api/tasks?${query}`, isTaskList, { signal })
    },
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  const refresh = () => void tasks.refetch()

  return (
    <div className="pt-2">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <label className="flex items-center gap-2 text-body-sm">
          Status
          <select value={state} onChange={(event) => {
            const value = event.currentTarget.value
            setParams(value ? { state: value } : {})
          }} className="min-h-9 rounded-md border border-border-strong bg-surface px-2.5">
            <option value="">All statuses</option>
            {Object.entries(statuses).map(([value, { label }]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <Button variant="outline" size="sm" className="min-h-9" disabled={tasks.isFetching} onClick={refresh}>
          <RefreshCw aria-hidden /> Refresh
        </Button>
      </div>
      {tasks.isPending && <DataState kind="loading" message="Loading tasks…" />}
      {tasks.isError && <DataState kind="error" message={tasks.isRefetchError ? "Task refresh failed." : "Tasks unavailable."} onRetry={refresh} />}
      {tasks.data?.tasks.length === 0 && <DataState kind="empty" message="0 tasks" />}
      {!!tasks.data?.tasks.length && (
        <table role="table" className="w-full text-left text-body-sm max-lg:block lg:table-fixed" aria-busy={tasks.isFetching}>
          <caption className="sr-only">Recent tasks</caption>
          <thead role="rowgroup" className="sr-only lg:not-sr-only">
            <tr role="row" className="border-b text-muted-foreground">
              <th role="columnheader" scope="col" className={cn(headingClass, "w-1/4")}>Task</th>
              <th role="columnheader" scope="col" className={cn(headingClass, "w-1/8")}>Status</th>
              <th role="columnheader" scope="col" className={cn(headingClass, "w-1/8")}>Agent</th>
              <th role="columnheader" scope="col" className={headingClass}>Progress</th>
              <th role="columnheader" scope="col" className={cn(headingClass, "w-1/10")} aria-sort="descending">Updated</th>
              <th role="columnheader" scope="col" className={cn(headingClass, "w-1/10")}>Created</th>
            </tr>
          </thead>
          <tbody role="rowgroup" className="max-lg:block">
            {tasks.data.tasks.map((task) => {
              const { label, Icon, color } = statuses[task.state]
              return (
                <tr role="row" key={task.id} className="border-b align-top *:min-w-0 *:wrap-anywhere max-lg:grid max-lg:grid-cols-2 max-lg:gap-x-4 max-lg:gap-y-2 max-lg:py-3 lg:*:py-3 lg:*:pr-3">
                  <td role="cell" className="max-lg:col-span-2">
                    <Link to={`/inbox/${encodeURIComponent(task.handle)}?peek=1`} className="font-mono underline decoration-border-strong underline-offset-2 hover:decoration-current">
                      {task.handle}
                    </Link>
                    <div className="mt-1 font-mono text-mono-sm text-muted-foreground">{task.id}</div>
                  </td>
                  <td role="cell">
                    <span className={cn("inline-flex items-center gap-1.5 rounded-full border bg-muted px-2 py-0.5 text-label-sm font-medium", color)}>
                      <Icon aria-hidden className="size-3 shrink-0" /> {label}
                    </span>
                  </td>
                  <td role="cell">{task.agent}</td>
                  <td role="cell" className="whitespace-pre-wrap max-lg:col-span-2 empty:max-lg:hidden">{task.progress}</td>
                  <td role="cell">
                    <span className="mr-1 text-muted-foreground lg:hidden">Updated</span><Time value={task.updated_at} />
                  </td>
                  <td role="cell">
                    <span className="mr-1 text-muted-foreground lg:hidden">Created</span><Time value={task.created_at} />
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
    </div>
  )
}
