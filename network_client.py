#!/usr/bin/env python3
"""
Network Client for SmartFileGuard LAN Deployment
Sends alerts and file events to central server
"""

import os
import sys
import json
import time
import uuid
import socket
import logging
import platform
import threading
from datetime import datetime
from typing import Dict, Optional
from queue import Queue
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from network_config import NetworkConfig

logger = logging.getLogger(__name__)


class NetworkClient:
    """Handles communication with central server"""
    
    def __init__(self):
        self.server_url = NetworkConfig.get_server_url()
        self.node_name = NetworkConfig.NODE_NAME
        self.node_group = NetworkConfig.NODE_GROUP
        self.api_key = NetworkConfig.API_KEY
        
        # Offline queue
        self.offline_queue = Queue(maxsize=NetworkConfig.OFFLINE_BUFFER_SIZE)
        self.is_online = True
        
        # Session with retry
        self.session = self._create_session()
        
        # Background worker for sending queued events
        self.running = True
        self.worker_thread = threading.Thread(target=self._process_queue, daemon=True)
        self.worker_thread.start()
        
        # Heartbeat timer
        self.heartbeat_timer = None
        self._start_heartbeat()
        
        logger.info(f"Network client initialized for node: {self.node_name}")
        logger.info(f"Central server: {self.server_url}")
    
    def _create_session(self):
        """Create requests session with retry strategy"""
        session = requests.Session()
        retry = Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=[500, 502, 503, 504]
        )
        adapter = HTTPAdapter(max_retries=retry)
        session.mount('http://', adapter)
        session.mount('https://', adapter)
        session.headers.update({'X-API-Key': self.api_key})
        return session
    
    def _start_heartbeat(self):
        """Start periodic heartbeat"""
        def send_heartbeat():
            while self.running:
                time.sleep(NetworkConfig.SYNC_INTERVAL)
                self.send_heartbeat()
        
        thread = threading.Thread(target=send_heartbeat, daemon=True)
        thread.start()
    
    def send_heartbeat(self):
        """Send heartbeat to central server"""
        stats = {
            'tracked_files': len(getattr(self, 'file_cache', {})),
            'uptime': time.time() - getattr(self, 'start_time', time.time())
        }
        
        data = {
            'node_name': self.node_name,
            'stats': stats,
            'timestamp': datetime.now().isoformat()
        }
        
        self._send_request('POST', '/api/heartbeat', data)
    
    def send_alert(self, alert_data: Dict) -> bool:
        """Send alert to central server"""
        # Add node info
        alert_data['node_name'] = self.node_name
        alert_data['node_group'] = self.node_group
        alert_data['alert_id'] = str(uuid.uuid4())
        alert_data['alert_time'] = datetime.now().isoformat()
        
        return self._send_request('POST', '/api/alert', alert_data)
    
    def send_file_event(self, event_data: Dict) -> bool:
        """Send file change event to central server"""
        event_data['node_name'] = self.node_name
        event_data['event_time'] = datetime.now().isoformat()
        
        return self._send_request('POST', '/api/file-event', event_data)
    
    def register_node(self, version: str = None, os_info: str = None) -> bool:
        """Register this node with central server"""
        data = {
            'node_name': self.node_name,
            'node_group': self.node_group,
            'version': version,
            'os_info': os_info or platform.platform()
        }
        
        return self._send_request('POST', '/api/register', data)
    
    def _send_request(self, method: str, endpoint: str, data: Dict = None) -> bool:
        """Send request to central server with offline handling"""
        url = f"{self.server_url}{endpoint}"
        
        try:
            response = self.session.request(method, url, json=data, timeout=10)
            
            if response.status_code == 200:
                if not self.is_online:
                    self.is_online = True
                    logger.info("Reconnected to central server")
                return True
            else:
                logger.warning(f"Server returned {response.status_code}: {response.text}")
                self._queue_offline(endpoint, data)
                return False
                
        except requests.exceptions.RequestException as e:
            logger.warning(f"Connection error: {e}")
            self.is_online = False
            self._queue_offline(endpoint, data)
            return False
    
    def _queue_offline(self, endpoint: str, data: Dict):
        """Queue request for later when offline"""
        if self.offline_queue.qsize() < NetworkConfig.OFFLINE_BUFFER_SIZE:
            self.offline_queue.put({
                'endpoint': endpoint,
                'data': data,
                'timestamp': time.time()
            })
            logger.debug(f"Queued offline request for {endpoint}")
    
    def _process_queue(self):
        """Process queued offline requests"""
        while self.running:
            try:
                # Wait for items
                item = self.offline_queue.get(timeout=5)
                
                # Check if we're online
                if self.is_online:
                    # Try to send
                    url = f"{self.server_url}{item['endpoint']}"
                    try:
                        self.session.post(url, json=item['data'], timeout=10)
                        logger.debug(f"Sent queued request for {item['endpoint']}")
                    except Exception as e:
                        # Re-queue if still failing
                        logger.warning(f"Failed to send queued request: {e}")
                        self.offline_queue.put(item)
                else:
                    # Re-queue for later
                    self.offline_queue.put(item)
                    time.sleep(10)
                    
            except Exception as e:
                logger.debug(f"Queue processing: {e}")
    
    def stop(self):
        """Stop the client"""
        self.running = False
        logger.info("Network client stopped")


class AlertForwarder:
    """Integrates with existing alert system to forward to central server"""
    
    def __init__(self, network_client: NetworkClient):
        self.network_client = network_client
        self.enabled = NetworkConfig.FORWARD_ALERTS
    
    def forward_alert(self, change_data: Dict) -> bool:
        """Forward an alert to central server"""
        if not self.enabled:
            return False
        
        alert_data = {
            'alert_type': change_data.get('change_type', 'FILE_CHANGE'),
            'description': f"{change_data.get('change_type')} of {os.path.basename(change_data.get('file_path', ''))}",
            'severity': change_data.get('risk_level', 'MEDIUM'),
            'file_path': change_data.get('file_path'),
            'process_name': change_data.get('process_name'),
            'user_name': change_data.get('user_name'),
            'risk_score': change_data.get('risk_score', 0),
            'details': json.dumps(change_data.get('details', {}))
        }
        
        return self.network_client.send_alert(alert_data)
    
    def forward_file_event(self, event_data: Dict) -> bool:
        """Forward file change event to central server"""
        if not self.enabled:
            return False
        
        return self.network_client.send_file_event(event_data)