const { Server } = require('socket.io');

const io = new Server(server, { cors: { origin: '*', credentials: true } });
io.use(authenticateSocket);
