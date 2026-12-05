// Shepherd QA: gofmt, go vet, the race-detector test run, and the coverage floor.
export default {
  name: 'Shepherd',
  suites: {
    fmt: { type: 'cmd', cmd: 'sh', args: ['-c', 'test -z "$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }'], description: 'gofmt reports nothing', tags: ['regression'] },
    vet: { type: 'cmd', cmd: 'go', args: ['vet', './...'], description: 'go vet', tags: ['regression'] },
    unit: { type: 'cmd', cmd: 'go', args: ['test', '-race', '-count=1', './...'], lease: 'build', description: 'go test with the race detector', tags: ['regression'] },
    cover: { type: 'cmd', cmd: 'scripts/coverage', lease: 'build', description: 'tests with the race detector, then the coverage floor', tags: ['regression'] },
  },
  release: { requireGreen: ['fmt', 'vet', 'unit', 'cover'] },
};
