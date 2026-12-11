from fastapi import Depends, FastAPI, WebSocket

app = FastAPI()


@app.get("/scores")
def scores(user=Depends(get_current_user)):
    return list_scores(user)


@app.websocket("/live")
async def live(websocket: WebSocket, token: str):
    player = player_of(token)
    if player is None:
        await websocket.close(code=1008)
        return
    await websocket.accept()
    while True:
        await save_score(player, await websocket.receive_json())
