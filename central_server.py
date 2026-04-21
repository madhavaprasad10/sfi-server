#!/usr/bin/env python3
"""
Central Alert Server for SmartFileGuard LAN Deployment
Receives alerts from multiple nodes and provides unified dashboard
"""

import os
import sys
import json
import sqlite3
import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from flask import Flask, request, jsonify, render_template_string
from flask_cors import CORS

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from network_config import NetworkConfig

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [CENTRAL] - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('central_server.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)  # Enable CORS for all routes


class CentralDatabase:
    """Central database for storing alerts from all nodes"""
    
    def __init__(self, db_path: str = 'central_forensics.db'):
        self.db_path = db_path
        self._init_db()
    
    def _get_conn(self):
        return sqlite3.connect(self.db_path, timeout=30)
    
    def _init_db(self):
        conn = self._get_conn()
        cursor = conn.cursor()
        
        # Nodes table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_name TEXT UNIQUE NOT NULL,
                node_group TEXT,
                ip_address TEXT,
                last_seen DATETIME,
                status TEXT DEFAULT 'active',
                first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                version TEXT,
                os_info TEXT
            )
        ''')
        
        # Alerts table with node info
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT,
                node_name TEXT NOT NULL,
                alert_time DATETIME,
                alert_type TEXT NOT NULL,
                description TEXT,
                severity TEXT,
                file_path TEXT,
                process_name TEXT,
                user_name TEXT,
                risk_score REAL,
                details TEXT,
                received_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                resolved BOOLEAN DEFAULT 0
            )
        ''')
        
        # File history across all nodes
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS file_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_name TEXT NOT NULL,
                event_time DATETIME,
                file_path TEXT NOT NULL,
                change_type TEXT,
                user_name TEXT,
                process_name TEXT,
                hash_before TEXT,
                hash_after TEXT,
                risk_score REAL
            )
        ''')
        
        # Heartbeat logs
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS heartbeats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_name TEXT NOT NULL,
                heartbeat_time DATETIME DEFAULT CURRENT_TIMESTAMP,
                status TEXT,
                stats TEXT
            )
        ''')
        
        # Indexes
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_node ON alerts(node_name)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(alert_time)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_nodes_last_seen ON nodes(last_seen)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_file_history_node ON file_history(node_name)')
        
        conn.commit()
        logger.info(f"Central database initialized: {self.db_path}")
    
    def register_node(self, node_name: str, node_group: str, ip_address: str, 
                      version: str = None, os_info: str = None) -> bool:
        """Register or update a node"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                INSERT INTO nodes (node_name, node_group, ip_address, last_seen, version, os_info)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_name) DO UPDATE SET
                    node_group = excluded.node_group,
                    ip_address = excluded.ip_address,
                    last_seen = excluded.last_seen,
                    version = excluded.version,
                    os_info = excluded.os_info,
                    status = 'active'
            ''', (node_name, node_group, ip_address, datetime.now(), version, os_info))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Failed to register node: {e}")
            return False
        finally:
            conn.close()
    
    def save_alert(self, alert_data: Dict) -> bool:
        """Save alert from a node"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                INSERT INTO alerts (
                    alert_id, node_name, alert_time, alert_type, description,
                    severity, file_path, process_name, user_name, risk_score, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                alert_data.get('alert_id'),
                alert_data.get('node_name'),
                alert_data.get('alert_time'),
                alert_data.get('alert_type'),
                alert_data.get('description'),
                alert_data.get('severity'),
                alert_data.get('file_path'),
                alert_data.get('process_name'),
                alert_data.get('user_name'),
                alert_data.get('risk_score'),
                alert_data.get('details')
            ))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Failed to save alert: {e}")
            return False
        finally:
            conn.close()
    
    def save_file_event(self, event_data: Dict) -> bool:
        """Save file change event"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                INSERT INTO file_history (
                    node_name, event_time, file_path, change_type,
                    user_name, process_name, hash_before, hash_after, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                event_data.get('node_name'),
                event_data.get('event_time'),
                event_data.get('file_path'),
                event_data.get('change_type'),
                event_data.get('user_name'),
                event_data.get('process_name'),
                event_data.get('hash_before'),
                event_data.get('hash_after'),
                event_data.get('risk_score')
            ))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Failed to save file event: {e}")
            return False
        finally:
            conn.close()
    
    def update_heartbeat(self, node_name: str, stats: Dict = None) -> bool:
        """Update node heartbeat"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        try:
            cursor.execute('''
                INSERT INTO heartbeats (node_name, stats)
                VALUES (?, ?)
            ''', (node_name, json.dumps(stats) if stats else None))
            
            cursor.execute('''
                UPDATE nodes SET last_seen = ? WHERE node_name = ?
            ''', (datetime.now(), node_name))
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Failed to update heartbeat: {e}")
            return False
        finally:
            conn.close()
    
    def get_nodes(self) -> List[Dict]:
        """Get all registered nodes"""
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM nodes ORDER BY last_seen DESC
        ''')
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]
    
    def get_alerts(self, node_name: str = None, severity: str = None,
                   limit: int = 100) -> List[Dict]:
        """Get alerts with filters"""
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        
        if node_name:
            query += " AND node_name = ?"
            params.append(node_name)
        
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        
        query += " ORDER BY alert_time DESC LIMIT ?"
        params.append(limit)
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]
    
    def get_stats(self) -> Dict:
        """Get central system statistics"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        # Node count
        cursor.execute("SELECT COUNT(*) as count FROM nodes WHERE status = 'active'")
        active_nodes = cursor.fetchone()[0]
        
        cursor.execute("SELECT COUNT(*) as count FROM nodes")
        total_nodes = cursor.fetchone()[0]
        
        # Alert stats
        cursor.execute("SELECT COUNT(*) as count FROM alerts")
        total_alerts = cursor.fetchone()[0]
        
        cursor.execute("""
            SELECT severity, COUNT(*) as count 
            FROM alerts 
            GROUP BY severity
        """)
        severity_counts = {row[0]: row[1] for row in cursor.fetchall()}
        
        # Recent alerts (last 24 hours)
        cursor.execute("""
            SELECT COUNT(*) as count FROM alerts 
            WHERE alert_time > datetime('now', '-1 day')
        """)
        recent_alerts = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'active_nodes': active_nodes,
            'total_nodes': total_nodes,
            'total_alerts': total_alerts,
            'recent_alerts_24h': recent_alerts,
            'severity_breakdown': severity_counts
        }


# Initialize database
db = CentralDatabase()


# API Routes
@app.route('/api/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '2.1.0'
    })


@app.route('/api/register', methods=['POST'])
def register_node():
    """Register a node"""
    data = request.json
    
    node_name = data.get('node_name')
    node_group = data.get('node_group', 'default')
    ip_address = request.remote_addr
    
    if not node_name:
        return jsonify({'error': 'node_name required'}), 400
    
    # Verify API key
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    db.register_node(
        node_name=node_name,
        node_group=node_group,
        ip_address=ip_address,
        version=data.get('version'),
        os_info=data.get('os_info')
    )
    
    return jsonify({'status': 'registered', 'node': node_name})


@app.route('/api/alert', methods=['POST'])
def receive_alert():
    """Receive alert from node"""
    data = request.json
    
    # Verify API key
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    db.save_alert(data)
    logger.info(f"Alert received from {data.get('node_name')}: {data.get('alert_type')}")
    
    return jsonify({'status': 'received', 'alert_id': data.get('alert_id')})


@app.route('/api/file-event', methods=['POST'])
def receive_file_event():
    """Receive file change event from node"""
    data = request.json
    
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    db.save_file_event(data)
    logger.debug(f"File event from {data.get('node_name')}: {data.get('file_path')}")
    
    return jsonify({'status': 'received'})


@app.route('/api/heartbeat', methods=['POST'])
def heartbeat():
    """Receive heartbeat from node"""
    data = request.json
    
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    db.update_heartbeat(data.get('node_name'), data.get('stats'))
    
    return jsonify({'status': 'ok'})


@app.route('/api/nodes', methods=['GET'])
def get_nodes():
    """Get all nodes"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    nodes = db.get_nodes()
    return jsonify({'nodes': nodes})


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get alerts with filters"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    node_name = request.args.get('node')
    severity = request.args.get('severity')
    limit = int(request.args.get('limit', 100))
    
    alerts = db.get_alerts(node_name, severity, limit)
    return jsonify({'alerts': alerts, 'count': len(alerts)})


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get system statistics"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    stats = db.get_stats()
    return jsonify(stats)


@app.route('/dashboard', methods=['GET'])
def dashboard():
    """Simple web dashboard (optional)"""
    stats = db.get_stats()
    nodes = db.get_nodes()
    recent_alerts = db.get_alerts(limit=50)
    
    # Simple HTML dashboard
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>SmartFileGuard - Central Dashboard</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }
            h1 { color: #2c3e50; }
            .stats { display: flex; gap: 20px; margin-bottom: 30px; }
            .stat-card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); flex: 1; }
            .stat-card h3 { margin: 0 0 10px 0; color: #7f8c8d; }
            .stat-card .value { font-size: 32px; font-weight: bold; color: #2c3e50; }
            table { width: 100%; background: white; border-collapse: collapse; border-radius: 8px; overflow: hidden; }
            th, td { padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }
            th { background: #34495e; color: white; }
            .critical { color: #e74c3c; font-weight: bold; }
            .high { color: #e67e22; font-weight: bold; }
            .medium { color: #f39c12; }
            .low { color: #27ae60; }
            .refresh { float: right; margin-bottom: 20px; padding: 10px 20px; background: #3498db; color: white; border: none; border-radius: 5px; cursor: pointer; }
        </style>
    </head>
    <body>
        <h1>🔒 SmartFileGuard Central Dashboard</h1>
        <button class="refresh" onclick="location.reload()">⟳ Refresh</button>
        
        <div class="stats">
            <div class="stat-card">
                <h3>Active Nodes</h3>
                <div class="value">{active_nodes}</div>
            </div>
            <div class="stat-card">
                <h3>Total Alerts</h3>
                <div class="value">{total_alerts}</div>
            </div>
            <div class="stat-card">
                <h3>Last 24h</h3>
                <div class="value">{recent_alerts}</div>
            </div>
        </div>
        
        <h2>📊 Nodes</h2>
        <table>
            <tr><th>Node Name</th><th>Group</th><th>IP Address</th><th>Last Seen</th><th>Status</th></tr>
            {nodes_rows}
        </table>
        
        <h2>🚨 Recent Alerts</h2>
        <table>
            <tr><th>Time</th><th>Node</th><th>Type</th><th>Severity</th><th>File</th><th>User</th></tr>
            {alerts_rows}
        </table>
    </body>
    </html>
    '''
    
    nodes_rows = ''.join([
        f"<tr><td>{n['node_name']}</td><td>{n.get('node_group', '-')}</td>"
        f"<td>{n.get('ip_address', '-')}</td><td>{n.get('last_seen', '-')[:19]}</td>"
        f"<td>{n.get('status', 'unknown')}</td></tr>"
        for n in nodes
    ])
    
    def get_severity_class(severity):
        classes = {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low'}
        return classes.get(severity, '')
    
    alerts_rows = ''.join([
        f"<tr><td>{a['alert_time'][:19]}</td><td>{a.get('node_name', '-')}</td>"
        f"<td>{a.get('alert_type', '-')[:30]}</td>"
        f"<td class='{get_severity_class(a.get('severity', ''))}'>{a.get('severity', '-')}</td>"
        f"<td>{a.get('file_path', '-').split('/')[-1][:30]}</td>"
        f"<td>{a.get('user_name', '-')}</td></tr>"
        for a in recent_alerts[:30]
    ])
    
    return html.format(
        active_nodes=stats['active_nodes'],
        total_alerts=stats['total_alerts'],
        recent_alerts=stats['recent_alerts_24h'],
        nodes_rows=nodes_rows,
        alerts_rows=alerts_rows
    )


def main():
    """Start central server"""
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║         SmartFileGuard Central Server v2.1.0                 ║
╠══════════════════════════════════════════════════════════════╣
║  Server URL: http://{NetworkConfig.SERVER_HOST}:{NetworkConfig.SERVER_PORT}     ║
║  Dashboard:  http://{NetworkConfig.SERVER_HOST}:{NetworkConfig.SERVER_PORT}/dashboard  ║
║  API Key:    {NetworkConfig.API_KEY[:20]}...                       ║
╠══════════════════════════════════════════════════════════════╣
║  Endpoints:                                                  ║
║    POST /api/register  - Register a node                     ║
║    POST /api/alert     - Receive alert                       ║
║    POST /api/heartbeat - Receive heartbeat                   ║
║    GET  /api/nodes     - List all nodes                      ║
║    GET  /api/alerts    - Get alerts                          ║
║    GET  /api/stats     - Get statistics                      ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    logger.info(f"Starting central server on {NetworkConfig.SERVER_HOST}:{NetworkConfig.SERVER_PORT}")
    app.run(host=NetworkConfig.SERVER_HOST, port=NetworkConfig.SERVER_PORT, debug=False, threaded=True)


if __name__ == '__main__':
    main()