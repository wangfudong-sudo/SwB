import { expect, test } from "@playwright/test"

test("the task board filters, refreshes, and previews a conversation without marking it read", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  const writes: string[] = []
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname
    if (path.startsWith("/api/") && request.method() !== "GET") writes.push(path)
  })

  await page.goto("/inbox")
  await page.getByRole("button", { name: "Search", exact: true }).click()
  const search = page.getByRole("dialog", { name: "Search", exact: true })
  await search.getByRole("combobox").fill("tasks")
  await search.getByRole("option", { name: "Tasks", exact: true }).click()
  await expect(page).toHaveURL("/tasks")
  await expect(page.getByRole("heading", { name: "Tasks", exact: true })).toBeVisible()
  const recent = page.getByRole("table", { name: "Recent tasks" })
  await expect(recent.getByRole("link", { name: "h_example_coding" })).toBeVisible()

  const status = page.getByRole("combobox", { name: "Status" })
  await expect(status.getByRole("option")).toHaveText(["All statuses", "Queued", "Working", "Blocked", "Done", "Failed", "Cancelled"])
  await status.selectOption("failed")
  await expect(page).toHaveURL("/tasks?state=failed")
  await expect(page.getByText("0 tasks", { exact: true })).toBeVisible()

  await status.selectOption("queued")
  const handle = recent.getByRole("link", { name: "h_example_coding" })
  await expect(handle).toBeVisible()
  const refreshed = page.waitForResponse((response) => {
    const url = new URL(response.url())
    return url.pathname === "/api/tasks" && url.searchParams.get("state") === "queued"
  })
  await page.getByRole("button", { name: "Refresh", exact: true }).click()
  expect((await refreshed).ok()).toBe(true)

  await handle.click()
  await expect(page).toHaveURL("/inbox/h_example_coding?peek=1")
  await expect(page.getByText("Review the build output.", { exact: true })).toBeVisible()
  await page.reload()
  await expect(page.getByText("Review the build output.", { exact: true })).toBeVisible()
  await page.goBack()
  await expect(status).toHaveValue("queued")
  expect(writes).toEqual([])
})
