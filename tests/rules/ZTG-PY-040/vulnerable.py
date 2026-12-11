from fastapi import Depends, FastAPI, WebSocket

app = FastAPI()


@app.get("/scores")
def scores(user=Depends(get_current_user)):
    return list_scores(user)


@app.websocket("/live")
async def live(websocket: WebSocket):
    await websocket.accept()
    while True:
        await save_score(await websocket.receive_json())
