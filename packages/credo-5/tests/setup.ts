jest.setTimeout(120000)

// The unit tests are shared with packages/credo-6, which runs on vitest.
;(globalThis as { vi?: typeof jest }).vi = jest
