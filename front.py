import asyncio, os
LISTEN=int(os.environ.get("PORT","8000")); REN_PORT=int(os.environ.get("REN_PORT","8001")); HU_PORT=int(os.environ.get("HU_PORT","8002"))
async def pipe(reader,writer):
    try:
        while True:
            data=await reader.read(65536)
            if not data: break
            writer.write(data); await writer.drain()
    except (ConnectionError,asyncio.CancelledError): pass
    finally:
        try: writer.close()
        except Exception: pass
async def handle(reader,writer):
    try: head=await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"),30)
    except Exception: writer.close(); return
    parts=head.split(b"\r\n",1)[0].split(b" ")
    path=parts[1] if len(parts)>1 else b"/"
    target=HU_PORT if path.startswith(b"/hu") else REN_PORT
    try: up_reader,up_writer=await asyncio.open_connection("127.0.0.1",target)
    except OSError: writer.close(); return
    up_writer.write(head); await up_writer.drain()
    await asyncio.gather(pipe(reader,up_writer),pipe(up_reader,writer))
async def main():
    server=await asyncio.start_server(handle,"0.0.0.0",LISTEN)
    async with server: await server.serve_forever()
if __name__=="__main__": asyncio.run(main())
