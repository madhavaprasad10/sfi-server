#!/usr/bin/env python3
"""
Network Configuration for LAN Deployment
"""

import os
import json
import socket
from pathlib import Path
from typing import Dict, Optional

class NetworkConfig:
    """Central network configuration for LAN deployment"""
    
    # Server configuration
    SERVER_HOST = os.environ.get('SFG_SERVER_HOST', '0.0.0.0')  # Listen on all interfaces
    SERVER_PORT = int(os.environ.get('SFG_SERVER_PORT', 5000))
    
    # Client configuration - auto-detect or set manually
    CENTRAL_SERVER = os.environ.get('SFG_CENTRAL_SERVER', None)  # e.g., '192.168.1.100'
    
    # Node identification
    NODE_NAME = os.environ.get('SFG_NODE_NAME', socket.gethostname())
    NODE_GROUP = os.environ.get('SFG_NODE_GROUP', 'default')
    
    # Database (central server uses PostgreSQL/MySQL, clients use local SQLite)
    USE_CENTRAL_DB = os.environ.get('SFG_USE_CENTRAL_DB', 'false').lower() == 'true'
    
    # PostgreSQL settings (for central server)
    PG_HOST = os.environ.get('SFG_PG_HOST', 'localhost')
    PG_PORT = int(os.environ.get('SFG_PG_PORT', 5432))
    PG_DATABASE = os.environ.get('SFG_PG_DATABASE', 'smartfileguard')
    PG_USER = os.environ.get('SFG_PG_USER', 'sfg_user')
    PG_PASSWORD = os.environ.get('SFG_PG_PASSWORD', '')
    
    # API authentication
    API_KEY = os.environ.get('SFG_API_KEY', 'change-this-secret-key')
    API_SECRET = os.environ.get('SFG_API_SECRET', 'change-this-secret')
    
    # Alert forwarding
    FORWARD_ALERTS = os.environ.get('SFG_FORWARD_ALERTS', 'true').lower() == 'true'
    ALERT_RETRY_COUNT = 3
    ALERT_RETRY_DELAY = 5  # seconds
    
    # Sync settings
    SYNC_INTERVAL = int(os.environ.get('SFG_SYNC_INTERVAL', 60))  # seconds
    OFFLINE_BUFFER_SIZE = 1000  # Max offline alerts to store
    
    @classmethod
    def get_server_url(cls) -> str:
        """Get central server URL"""
        if cls.CENTRAL_SERVER:
            return f"http://{cls.CENTRAL_SERVER}:{cls.SERVER_PORT}"
        return f"http://localhost:{cls.SERVER_PORT}"
    
    @classmethod
    def save_config(cls, filepath: str = 'network_config.json'):
        """Save current configuration to file"""
        config = {
            'server_host': cls.SERVER_HOST,
            'server_port': cls.SERVER_PORT,
            'central_server': cls.CENTRAL_SERVER,
            'node_name': cls.NODE_NAME,
            'node_group': cls.NODE_GROUP,
            'use_central_db': cls.USE_CENTRAL_DB,
            'forward_alerts': cls.FORWARD_ALERTS,
            'sync_interval': cls.SYNC_INTERVAL
        }
        with open(filepath, 'w') as f:
            json.dump(config, f, indent=4)
        print(f"✅ Configuration saved to {filepath}")
    
    @classmethod
    def load_config(cls, filepath: str = 'network_config.json'):
        """Load configuration from file"""
        if os.path.exists(filepath):
            with open(filepath, 'r') as f:
                config = json.load(f)
                cls.SERVER_HOST = config.get('server_host', cls.SERVER_HOST)
                cls.SERVER_PORT = config.get('server_port', cls.SERVER_PORT)
                cls.CENTRAL_SERVER = config.get('central_server', cls.CENTRAL_SERVER)
                cls.NODE_NAME = config.get('node_name', cls.NODE_NAME)
                cls.NODE_GROUP = config.get('node_group', cls.NODE_GROUP)
                cls.USE_CENTRAL_DB = config.get('use_central_db', cls.USE_CENTRAL_DB)
                cls.FORWARD_ALERTS = config.get('forward_alerts', cls.FORWARD_ALERTS)
                cls.SYNC_INTERVAL = config.get('sync_interval', cls.SYNC_INTERVAL)
                print(f"✅ Configuration loaded from {filepath}")