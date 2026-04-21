#!/bin/bash
echo "Starting SmartFileGuard Central Server..."
export FLASK_APP=central_server.py
python3 central_server.py
