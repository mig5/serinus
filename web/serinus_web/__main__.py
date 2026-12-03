import os
import uvicorn

if __name__ == "__main__":
    uvicorn.run("serinus_web.app:app", host=os.environ.get("SERINUS_HOST", "127.0.0.1"),
                port=int(os.environ.get("SERINUS_PORT", "8000")))
