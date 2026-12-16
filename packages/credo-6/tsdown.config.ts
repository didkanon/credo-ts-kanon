import { defineConfig } from 'tsdown'

export default defineConfig({
  entry: ['src/index.ts'],
  format: 'esm',
  platform: 'node',
  outDir: 'build',
  unbundle: true,
  dts: true,
  sourcemap: true,
})
