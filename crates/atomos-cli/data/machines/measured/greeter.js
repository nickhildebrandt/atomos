// A greeter: the person's own service a coverage run measures. Its
// request path is known by construction: `/hello` runs greet(), and
// `/never`, which no test asks, would run never().
'use strict';
const http = require('node:http');

function greet(name) {
  return `hello ${name}\n`;
}

function never() {
  return 'never asked\n';
}

const server = http.createServer((request, response) => {
  if (request.url === '/never') {
    response.end(never());
    return;
  }
  response.end(greet('prober'));
});

// Its graceful stop, as a service's should be: Node.js writes its
// coverage as the process exits.
process.on('SIGTERM', () => {
  server.close();
  process.exit(0);
});

server.listen(8080);
