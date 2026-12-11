const { Server } = require('socket.io');

const io = new Server(server, { cors: { origin: ['https://app.example.com'], credentials: true } });
io.use(authenticateSocket);
