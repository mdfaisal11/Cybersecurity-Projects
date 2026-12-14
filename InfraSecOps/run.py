import uvicorn

if __name__ == "__main__":
    print("Starting InfraSecOps Web Console on http://localhost:8000 ...")
    uvicorn.run("secops.server.api:app", host="0.0.0.0", port=8000, reload=False)
