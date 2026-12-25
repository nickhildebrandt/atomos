// A service with no stop of its own: SIGTERM ends it before Node.js can
// write anything, which a coverage run says.
'use strict';

setInterval(() => {}, 60000);
