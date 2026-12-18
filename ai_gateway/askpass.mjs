#!/usr/bin/env node
// OpenSSH runs this helper only when prompting for the account password.
import {connect} from 'node:net';
if(!/password:\s*$/i.test(process.argv[2]||'') || process.env.SSH_ASKPASS_PROMPT)process.exit(1);
const socket=connect(process.env.HAIG_ASKPASS_SOCKET);
socket.setTimeout(3000,()=>socket.destroy());
socket.on('error',()=>process.exit(1));
socket.pipe(process.stdout);
