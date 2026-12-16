import type { Config } from 'jest'

const config: Config = {
  displayName: '@ajna-inc/kanon',
  testEnvironment: 'node',
  testMatch: ['<rootDir>/tests/**/*.test.ts'],
  transform: { '^.+\\.ts$': ['ts-jest', { tsconfig: '<rootDir>/tsconfig.json', isolatedModules: true }] },
  setupFilesAfterEnv: ['<rootDir>/tests/setup.ts'],
  // After the chain test a native handle (no JS handle is left, likely aries-askar-nodejs 0.2 ffi-napi) can keep the process alive.
  forceExit: true,
}

export default config
