#!/usr/bin/env python3
"""
Central Alert Server for SmartFileGuard LAN Deployment
With Enhanced Report Generation and Export
"""

import os
import sys
import json
import csv
import io
import sqlite3
import logging
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Optional
from flask import Flask, request, jsonify, render_template_string, send_file, make_response
from flask_cors import CORS
import pandas as pd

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
CORS(app)

# Create reports directory
REPORTS_DIR = Path('central_reports')
REPORTS_DIR.mkdir(exist_ok=True)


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
        
        # Reports table (track generated reports)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_name TEXT NOT NULL,
                report_type TEXT,
                format TEXT,
                node_filter TEXT,
                date_range TEXT,
                file_path TEXT,
                generated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                generated_by TEXT
            )
        ''')
        
        # Indexes
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_node ON alerts(node_name)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts(alert_time)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_nodes_last_seen ON nodes(last_seen)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_file_history_node ON file_history(node_name)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_file_history_time ON file_history(event_time)')
        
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
                   start_date: str = None, end_date: str = None,
                   limit: int = 1000) -> List[Dict]:
        """Get alerts with filters"""
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        
        if node_name and node_name != 'all':
            query += " AND node_name = ?"
            params.append(node_name)
        
        if severity and severity != 'all':
            query += " AND severity = ?"
            params.append(severity)
        
        if start_date:
            query += " AND date(alert_time) >= ?"
            params.append(start_date)
        
        if end_date:
            query += " AND date(alert_time) <= ?"
            params.append(end_date)
        
        query += " ORDER BY alert_time DESC LIMIT ?"
        params.append(limit)
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]
    
    def get_file_history(self, node_name: str = None, file_path: str = None,
                         start_date: str = None, end_date: str = None,
                         limit: int = 1000) -> List[Dict]:
        """Get file history with filters"""
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = "SELECT * FROM file_history WHERE 1=1"
        params = []
        
        if node_name and node_name != 'all':
            query += " AND node_name = ?"
            params.append(node_name)
        
        if file_path:
            query += " AND file_path LIKE ?"
            params.append(f"%{file_path}%")
        
        if start_date:
            query += " AND date(event_time) >= ?"
            params.append(start_date)
        
        if end_date:
            query += " AND date(event_time) <= ?"
            params.append(end_date)
        
        query += " ORDER BY event_time DESC LIMIT ?"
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
        
        # File history stats
        cursor.execute("SELECT COUNT(*) as count FROM file_history")
        total_events = cursor.fetchone()[0]
        
        # Unique files tracked
        cursor.execute("SELECT COUNT(DISTINCT file_path) as count FROM file_history")
        unique_files = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            'active_nodes': active_nodes,
            'total_nodes': total_nodes,
            'total_alerts': total_alerts,
            'recent_alerts_24h': recent_alerts,
            'severity_breakdown': severity_counts,
            'total_file_events': total_events,
            'unique_files_tracked': unique_files
        }
    
    def save_report_record(self, report_name: str, report_type: str, format: str,
                           node_filter: str, date_range: str, file_path: str,
                           generated_by: str = 'api'):
        """Save report generation record"""
        conn = self._get_conn()
        cursor = conn.cursor()
        
        cursor.execute('''
            INSERT INTO reports (report_name, report_type, format, node_filter, date_range, file_path, generated_by)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (report_name, report_type, format, node_filter, date_range, file_path, generated_by))
        conn.commit()
        conn.close()
    
    def get_reports(self) -> List[Dict]:
        """Get list of generated reports"""
        conn = self._get_conn()
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute('''
            SELECT * FROM reports ORDER BY generated_at DESC
        ''')
        rows = cursor.fetchall()
        conn.close()
        return [dict(row) for row in rows]


# Initialize database
db = CentralDatabase()


class ReportExporter:
    """Handle report generation and export in multiple formats"""
    
    @staticmethod
    def export_alerts(alerts: List[Dict], format: str, filename: str = None) -> Dict:
        """Export alerts in specified format"""
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"alerts_export_{timestamp}.{format}"
        
        filepath = REPORTS_DIR / filename
        
        if format == 'csv':
            return ReportExporter._to_csv(alerts, filepath)
        elif format == 'json':
            return ReportExporter._to_json(alerts, filepath)
        elif format == 'excel':
            return ReportExporter._to_excel(alerts, filepath)
        elif format == 'html':
            return ReportExporter._to_html(alerts, filepath)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    @staticmethod
    def _to_csv(data: List[Dict], filepath: Path) -> Dict:
        """Export to CSV"""
        if not data:
            # Create empty CSV with headers
            df = pd.DataFrame(columns=['alert_time', 'node_name', 'alert_type', 'severity', 
                                       'file_path', 'user_name', 'process_name', 'risk_score'])
        else:
            df = pd.DataFrame(data)
        
        df.to_csv(filepath, index=False)
        
        return {
            'filepath': str(filepath),
            'filename': filepath.name,
            'format': 'csv',
            'record_count': len(data),
            'file_size': filepath.stat().st_size
        }
    
    @staticmethod
    def _to_json(data: List[Dict], filepath: Path) -> Dict:
        """Export to JSON"""
        output = {
            'exported_at': datetime.now().isoformat(),
            'total_records': len(data),
            'data': data
        }
        
        with open(filepath, 'w') as f:
            json.dump(output, f, indent=2, default=str)
        
        return {
            'filepath': str(filepath),
            'filename': filepath.name,
            'format': 'json',
            'record_count': len(data),
            'file_size': filepath.stat().st_size
        }
    
    @staticmethod
    def _to_excel(data: List[Dict], filepath: Path) -> Dict:
        """Export to Excel with multiple sheets"""
        with pd.ExcelWriter(filepath, engine='openpyxl') as writer:
            # Main data sheet
            if data:
                df = pd.DataFrame(data)
                df.to_excel(writer, sheet_name='Alerts', index=False)
                
                # Summary sheet
                summary = ReportExporter._create_summary(data)
                summary_df = pd.DataFrame([summary])
                summary_df.to_excel(writer, sheet_name='Summary', index=False)
                
                # Severity breakdown sheet
                severity_df = pd.DataFrame(list(summary['severity_breakdown'].items()), 
                                           columns=['Severity', 'Count'])
                severity_df.to_excel(writer, sheet_name='Severity Breakdown', index=False)
                
                # Node breakdown sheet
                node_counts = {}
                for alert in data:
                    node = alert.get('node_name', 'unknown')
                    node_counts[node] = node_counts.get(node, 0) + 1
                node_df = pd.DataFrame(list(node_counts.items()), columns=['Node', 'Alert Count'])
                node_df.to_excel(writer, sheet_name='Node Breakdown', index=False)
            else:
                # Empty DataFrame
                pd.DataFrame().to_excel(writer, sheet_name='No Data', index=False)
        
        return {
            'filepath': str(filepath),
            'filename': filepath.name,
            'format': 'excel',
            'record_count': len(data),
            'file_size': filepath.stat().st_size
        }
    
    @staticmethod
    def _to_html(data: List[Dict], filepath: Path) -> Dict:
        """Export to HTML with styling"""
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>SmartFileGuard - Alert Export</title>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
                h1 {{ color: #2c3e50; }}
                .summary {{ background: white; padding: 20px; border-radius: 8px; margin-bottom: 20px; }}
                table {{ width: 100%; background: white; border-collapse: collapse; border-radius: 8px; overflow: hidden; }}
                th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
                th {{ background: #34495e; color: white; }}
                .critical {{ color: #e74c3c; font-weight: bold; }}
                .high {{ color: #e67e22; font-weight: bold; }}
                .medium {{ color: #f39c12; }}
                .low {{ color: #27ae60; }}
                .footer {{ margin-top: 20px; text-align: center; color: #7f8c8d; font-size: 12px; }}
            </style>
        </head>
        <body>
            <h1>🔒 SmartFileGuard - Alert Export</h1>
            <div class="summary">
                <h3>Export Summary</h3>
                <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                <p>Total Alerts: {len(data)}</p>
            </div>
            
            <h2>Alert Details</h2>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>Node</th>
                        <th>Type</th>
                        <th>Severity</th>
                        <th>File</th>
                        <th>User</th>
                        <th>Risk Score</th>
                    </tr>
                </thead>
                <tbody>
        """
        
        for alert in data[:1000]:  # Limit to 1000 for HTML readability
            severity_class = {
                'CRITICAL': 'critical',
                'HIGH': 'high', 
                'MEDIUM': 'medium',
                'LOW': 'low'
            }.get(alert.get('severity', ''), '')
            
            risk_score = alert.get('risk_score', 0)
            risk_pct = f"{risk_score:.1%}" if isinstance(risk_score, (int, float)) else str(risk_score)
            
            html_content += f"""
                    <tr>
                        <td>{alert.get('alert_time', '')[:19]}</td>
                        <td>{alert.get('node_name', '-')}</td>
                        <td>{alert.get('alert_type', '-')[:30]}</td>
                        <td class="{severity_class}">{alert.get('severity', '-')}</td>
                        <td>{alert.get('file_path', '-').split('/')[-1][:40]}</td>
                        <td>{alert.get('user_name', '-')}</td>
                        <td>{risk_pct}</td>
                    </tr>
            """
        
        html_content += f"""
                </tbody>
            </table>
            <div class="footer">
                Generated by SmartFileGuard v2.1.0 | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
            </div>
        </body>
        </html>
        """
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        return {
            'filepath': str(filepath),
            'filename': filepath.name,
            'format': 'html',
            'record_count': len(data),
            'file_size': filepath.stat().st_size
        }
    
    @staticmethod
    def _create_summary(data: List[Dict]) -> Dict:
        """Create summary statistics from alert data"""
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0}
        node_counts = {}
        
        for alert in data:
            severity = alert.get('severity', 'LOW')
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            node = alert.get('node_name', 'unknown')
            node_counts[node] = node_counts.get(node, 0) + 1
        
        return {
            'total_alerts': len(data),
            'severity_breakdown': severity_counts,
            'unique_nodes': len(node_counts),
            'top_nodes': dict(sorted(node_counts.items(), key=lambda x: x[1], reverse=True)[:5]),
            'export_time': datetime.now().isoformat()
        }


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
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    limit = int(request.args.get('limit', 100))
    
    alerts = db.get_alerts(node_name, severity, start_date, end_date, limit)
    return jsonify({'alerts': alerts, 'count': len(alerts)})


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get system statistics"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    stats = db.get_stats()
    return jsonify(stats)


# ==================== REPORT GENERATION ENDPOINTS ====================

@app.route('/api/report/alerts', methods=['GET', 'POST'])
def generate_alerts_report():
    """Generate alerts report"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    # Get parameters
    if request.method == 'POST':
        params = request.json
    else:
        params = request.args
    
    format_type = params.get('format', 'csv')
    node_name = params.get('node', 'all')
    severity = params.get('severity', 'all')
    start_date = params.get('start_date')
    end_date = params.get('end_date')
    
    # Validate format
    valid_formats = ['csv', 'json', 'excel', 'html']
    if format_type not in valid_formats:
        return jsonify({'error': f'Invalid format. Choose from {valid_formats}'}), 400
    
    # Get data
    alerts = db.get_alerts(
        node_name=node_name if node_name != 'all' else None,
        severity=severity if severity != 'all' else None,
        start_date=start_date,
        end_date=end_date,
        limit=10000
    )
    
    # Generate filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    node_suffix = node_name if node_name != 'all' else 'all_nodes'
    filename = f"alerts_{node_suffix}_{timestamp}.{format_type}"
    
    # Export
    result = ReportExporter.export_alerts(alerts, format_type, filename)
    
    # Save report record
    date_range = f"{start_date or 'all'} to {end_date or 'all'}"
    db.save_report_record(filename, 'alerts', format_type, node_name, date_range, result['filepath'])
    
    # Return download link or file
    if params.get('download', 'false').lower() == 'true':
        return send_file(
            result['filepath'],
            as_attachment=True,
            download_name=filename,
            mimetype='application/octet-stream'
        )
    
    return jsonify({
        'status': 'success',
        'report': result,
        'message': f'Report generated with {result["record_count"]} records'
    })


@app.route('/api/report/file-history', methods=['GET', 'POST'])
def generate_file_history_report():
    """Generate file history report"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    if request.method == 'POST':
        params = request.json
    else:
        params = request.args
    
    format_type = params.get('format', 'csv')
    node_name = params.get('node', 'all')
    file_path = params.get('file_path')
    start_date = params.get('start_date')
    end_date = params.get('end_date')
    
    valid_formats = ['csv', 'json', 'excel', 'html']
    if format_type not in valid_formats:
        return jsonify({'error': f'Invalid format. Choose from {valid_formats}'}), 400
    
    # Get data
    history = db.get_file_history(
        node_name=node_name if node_name != 'all' else None,
        file_path=file_path,
        start_date=start_date,
        end_date=end_date,
        limit=10000
    )
    
    # Generate filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    node_suffix = node_name if node_name != 'all' else 'all_nodes'
    filename = f"file_history_{node_suffix}_{timestamp}.{format_type}"
    
    # Export
    result = ReportExporter.export_alerts(history, format_type, filename)
    
    # Save report record
    date_range = f"{start_date or 'all'} to {end_date or 'all'}"
    db.save_report_record(filename, 'file_history', format_type, node_name, date_range, result['filepath'])
    
    if params.get('download', 'false').lower() == 'true':
        return send_file(
            result['filepath'],
            as_attachment=True,
            download_name=filename,
            mimetype='application/octet-stream'
        )
    
    return jsonify({
        'status': 'success',
        'report': result,
        'message': f'Report generated with {result["record_count"]} records'
    })


@app.route('/api/report/summary', methods=['GET'])
def generate_summary_report():
    """Generate summary report with statistics"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    stats = db.get_stats()
    nodes = db.get_nodes()
    
    # Get alerts by node for summary
    nodes_detail = []
    for node in nodes:
        node_alerts = db.get_alerts(node_name=node['node_name'], limit=1)
        nodes_detail.append({
            'node_name': node['node_name'],
            'node_group': node.get('node_group'),
            'last_seen': node.get('last_seen'),
            'status': node.get('status'),
            'alert_count': len(node_alerts) if node_alerts else 0
        })
    
    summary = {
        'generated_at': datetime.now().isoformat(),
        'system_stats': stats,
        'nodes': nodes_detail,
        'time_range': {
            'oldest_alert': None,
            'newest_alert': None
        }
    }
    
    # Get time range
    alerts = db.get_alerts(limit=1)
    if alerts:
        summary['time_range']['newest_alert'] = alerts[0].get('alert_time')
    
    old_alerts = db.get_alerts(limit=1)
    if old_alerts:
        # Get oldest by reversing order
        old = db.get_alerts(limit=10000)
        if old:
            summary['time_range']['oldest_alert'] = old[-1].get('alert_time') if len(old) > 1 else old[0].get('alert_time')
    
    format_type = request.args.get('format', 'json')
    
    if format_type == 'json':
        return jsonify(summary)
    else:
        # Export as CSV
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"summary_report_{timestamp}.csv"
        filepath = REPORTS_DIR / filename
        
        # Flatten summary for CSV
        flat_data = [{
            'metric': 'active_nodes',
            'value': stats['active_nodes']
        }, {
            'metric': 'total_nodes',
            'value': stats['total_nodes']
        }, {
            'metric': 'total_alerts',
            'value': stats['total_alerts']
        }, {
            'metric': 'recent_alerts_24h',
            'value': stats['recent_alerts_24h']
        }, {
            'metric': 'total_file_events',
            'value': stats['total_file_events']
        }, {
            'metric': 'unique_files_tracked',
            'value': stats['unique_files_tracked']
        }]
        
        for severity, count in stats.get('severity_breakdown', {}).items():
            flat_data.append({
                'metric': f'severity_{severity.lower()}',
                'value': count
            })
        
        df = pd.DataFrame(flat_data)
        df.to_csv(filepath, index=False)
        
        if request.args.get('download', 'false').lower() == 'true':
            return send_file(
                filepath,
                as_attachment=True,
                download_name=filename,
                mimetype='application/octet-stream'
            )
        
        return jsonify({
            'status': 'success',
            'report': {
                'filepath': str(filepath),
                'filename': filename,
                'format': 'csv'
            }
        })


@app.route('/api/report/list', methods=['GET'])
def list_reports():
    """List all generated reports"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    reports = db.get_reports()
    
    # Add file existence check
    for report in reports:
        filepath = report.get('file_path')
        report['file_exists'] = os.path.exists(filepath) if filepath else False
        if report['file_exists']:
            report['file_size'] = os.path.getsize(filepath)
    
    return jsonify({'reports': reports, 'count': len(reports)})


@app.route('/api/report/download/<filename>', methods=['GET'])
def download_report(filename):
    """Download a generated report"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    filepath = REPORTS_DIR / filename
    
    if not filepath.exists():
        return jsonify({'error': 'Report not found'}), 404
    
    return send_file(
        filepath,
        as_attachment=True,
        download_name=filename,
        mimetype='application/octet-stream'
    )


@app.route('/api/report/delete/<filename>', methods=['DELETE'])
def delete_report(filename):
    """Delete a generated report"""
    api_key = request.headers.get('X-API-Key')
    if api_key != NetworkConfig.API_KEY:
        return jsonify({'error': 'Invalid API key'}), 401
    
    filepath = REPORTS_DIR / filename
    
    if not filepath.exists():
        return jsonify({'error': 'Report not found'}), 404
    
    try:
        os.remove(filepath)
        
        # Remove from database (optional)
        conn = db._get_conn()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM reports WHERE file_path = ?", (str(filepath),))
        conn.commit()
        conn.close()
        
        return jsonify({'status': 'success', 'message': f'Deleted {filename}'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


# ==================== WEB DASHBOARD ====================

@app.route('/dashboard', methods=['GET'])
def dashboard():
    """Enhanced web dashboard with report generation UI"""
    stats = db.get_stats()
    nodes = db.get_nodes()
    recent_alerts = db.get_alerts(limit=50)
    reports = db.get_reports()
    
    html = '''
    <!DOCTYPE html>
    <html>
    <head>
        <title>SmartFileGuard - Central Dashboard</title>
        <style>
            * { box-sizing: border-box; }
            body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #f0f2f5; }
            .header { background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: white; padding: 20px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
            .header h1 { margin: 0; font-size: 24px; }
            .header p { margin: 5px 0 0; opacity: 0.8; }
            .container { max-width: 1400px; margin: 0 auto; padding: 20px; }
            .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin-bottom: 30px; }
            .stat-card { background: white; padding: 20px; border-radius: 12px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); text-align: center; transition: transform 0.2s; }
            .stat-card:hover { transform: translateY(-2px); }
            .stat-card h3 { margin: 0 0 10px; color: #7f8c8d; font-size: 14px; text-transform: uppercase; letter-spacing: 1px; }
            .stat-card .value { font-size: 36px; font-weight: bold; color: #2c3e50; }
            .card { background: white; border-radius: 12px; padding: 20px; margin-bottom: 30px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
            .card h2 { margin: 0 0 20px; color: #2c3e50; font-size: 18px; border-left: 4px solid #3498db; padding-left: 15px; }
            table { width: 100%; border-collapse: collapse; }
            th, td { padding: 12px; text-align: left; border-bottom: 1px solid #e0e0e0; }
            th { background: #f8f9fa; font-weight: 600; color: #495057; }
            .critical { color: #e74c3c; font-weight: bold; }
            .high { color: #e67e22; font-weight: bold; }
            .medium { color: #f39c12; }
            .low { color: #27ae60; }
            .badge { display: inline-block; padding: 4px 10px; border-radius: 20px; font-size: 12px; font-weight: 500; }
            .badge-active { background: #d4edda; color: #155724; }
            .badge-inactive { background: #f8d7da; color: #721c24; }
            .btn { display: inline-block; padding: 8px 16px; border-radius: 6px; border: none; cursor: pointer; font-size: 14px; transition: all 0.2s; }
            .btn-primary { background: #3498db; color: white; }
            .btn-primary:hover { background: #2980b9; }
            .btn-success { background: #27ae60; color: white; }
            .btn-success:hover { background: #219a52; }
            .btn-danger { background: #e74c3c; color: white; }
            .btn-danger:hover { background: #c0392b; }
            .btn-sm { padding: 4px 8px; font-size: 12px; }
            .report-form { display: flex; gap: 15px; flex-wrap: wrap; align-items: flex-end; margin-bottom: 20px; }
            .form-group { display: flex; flex-direction: column; }
            .form-group label { font-size: 12px; color: #7f8c8d; margin-bottom: 4px; }
            .form-group select, .form-group input { padding: 8px 12px; border: 1px solid #ddd; border-radius: 6px; }
            .tabs { display: flex; gap: 10px; margin-bottom: 20px; border-bottom: 1px solid #ddd; }
            .tab { padding: 10px 20px; cursor: pointer; background: none; border: none; font-size: 14px; }
            .tab.active { border-bottom: 2px solid #3498db; color: #3498db; font-weight: 600; }
            .tab-content { display: none; }
            .tab-content.active { display: block; }
            .refresh-btn { float: right; background: #3498db; color: white; border: none; padding: 8px 16px; border-radius: 6px; cursor: pointer; margin-bottom: 15px; }
            @media (max-width: 768px) { .stats-grid { grid-template-columns: repeat(2, 1fr); } .report-form { flex-direction: column; } }
        </style>
    </head>
    <body>
        <div class="header">
            <h1>🔒 SmartFileGuard Central Dashboard</h1>
            <p>Real-time security monitoring across your network</p>
        </div>
        <div class="container">
            <button class="refresh-btn" onclick="location.reload()">⟳ Refresh</button>
            
            <div class="stats-grid">
                <div class="stat-card"><h3>Active Nodes</h3><div class="value">{active_nodes}</div></div>
                <div class="stat-card"><h3>Total Alerts</h3><div class="value">{total_alerts}</div></div>
                <div class="stat-card"><h3>Last 24h</h3><div class="value">{recent_alerts}</div></div>
                <div class="stat-card"><h3>File Events</h3><div class="value">{total_events}</div></div>
            </div>
            
            <div class="tabs">
                <button class="tab active" onclick="showTab('alerts')">🚨 Alerts</button>
                <button class="tab" onclick="showTab('nodes')">💻 Nodes</button>
                <button class="tab" onclick="showTab('reports')">📊 Reports</button>
                <button class="tab" onclick="showTab('export')">📤 Export</button>
            </div>
            
            <!-- Alerts Tab -->
            <div id="alerts-tab" class="tab-content active">
                <div class="card">
                    <h2>Recent Alerts</h2>
                    <div style="overflow-x: auto;">
                        <table>
                            <thead><tr><th>Time</th><th>Node</th><th>Type</th><th>Severity</th><th>File</th><th>User</th><th>Risk</th></tr></thead>
                            <tbody>
                                {alerts_rows}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- Nodes Tab -->
            <div id="nodes-tab" class="tab-content">
                <div class="card">
                    <h2>Connected Nodes</h2>
                    <div style="overflow-x: auto;">
                        <table>
                            <thead><tr><th>Node Name</th><th>Group</th><th>IP Address</th><th>Last Seen</th><th>Status</th><th>Version</th></tr></thead>
                            <tbody>
                                {nodes_rows}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- Reports Tab -->
            <div id="reports-tab" class="tab-content">
                <div class="card">
                    <h2>Generated Reports</h2>
                    <div style="overflow-x: auto;">
                        <table>
                            <thead><tr><th>Report Name</th><th>Type</th><th>Format</th><th>Generated</th><th>Size</th><th>Actions</th></tr></thead>
                            <tbody>
                                {reports_rows}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- Export Tab -->
            <div id="export-tab" class="tab-content">
                <div class="card">
                    <h2>Generate Report</h2>
                    <form id="reportForm" onsubmit="generateReport(event)">
                        <div class="report-form">
                            <div class="form-group">
                                <label>Report Type</label>
                                <select name="report_type" id="report_type">
                                    <option value="alerts">Alerts Report</option>
                                    <option value="file-history">File History Report</option>
                                    <option value="summary">Summary Report</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label>Format</label>
                                <select name="format" id="format">
                                    <option value="csv">CSV</option>
                                    <option value="json">JSON</option>
                                    <option value="excel">Excel</option>
                                    <option value="html">HTML</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label>Node (optional)</label>
                                <select name="node" id="node">
                                    <option value="all">All Nodes</option>
                                    {node_options}
                                </select>
                            </div>
                            <div class="form-group">
                                <label>Severity (optional)</label>
                                <select name="severity" id="severity">
                                    <option value="all">All Severities</option>
                                    <option value="CRITICAL">Critical</option>
                                    <option value="HIGH">High</option>
                                    <option value="MEDIUM">Medium</option>
                                    <option value="LOW">Low</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label>Start Date (optional)</label>
                                <input type="date" name="start_date" id="start_date">
                            </div>
                            <div class="form-group">
                                <label>End Date (optional)</label>
                                <input type="date" name="end_date" id="end_date">
                            </div>
                            <div class="form-group">
                                <button type="submit" class="btn btn-primary">📊 Generate Report</button>
                            </div>
                        </div>
                    </form>
                    <div id="reportResult" style="margin-top: 20px; display: none;"></div>
                </div>
            </div>
        </div>
        
        <script>
            function showTab(tabName) {
                document.querySelectorAll('.tab-content').forEach(tab => tab.classList.remove('active'));
                document.querySelectorAll('.tab').forEach(btn => btn.classList.remove('active'));
                document.getElementById(tabName + '-tab').classList.add('active');
                event.target.classList.add('active');
            }
            
            async function generateReport(event) {
                event.preventDefault();
                const formData = new FormData(event.target);
                const params = new URLSearchParams();
                for (let [key, value] of formData) {
                    if (value) params.append(key, value);
                }
                params.append('download', 'true');
                
                const reportType = document.getElementById('report_type').value;
                let endpoint = '/api/report/alerts';
                if (reportType === 'file-history') endpoint = '/api/report/file-history';
                if (reportType === 'summary') endpoint = '/api/report/summary';
                
                const resultDiv = document.getElementById('reportResult');
                resultDiv.innerHTML = '<div class="stat-card" style="text-align: center;">⏳ Generating report...</div>';
                resultDiv.style.display = 'block';
                
                try {
                    const response = await fetch(endpoint + '?' + params.toString(), {
                        headers: { 'X-API-Key': '{api_key}' }
                    });
                    
                    if (response.ok) {
                        const blob = await response.blob();
                        const url = window.URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = response.headers.get('Content-Disposition')?.split('filename=')[1] || 'report.csv';
                        document.body.appendChild(a);
                        a.click();
                        document.body.removeChild(a);
                        window.URL.revokeObjectURL(url);
                        resultDiv.innerHTML = '<div class="stat-card" style="text-align: center; color: #27ae60;">✅ Report generated and downloaded!</div>';
                        setTimeout(() => { resultDiv.style.display = 'none'; }, 3000);
                    } else {
                        const error = await response.json();
                        resultDiv.innerHTML = '<div class="stat-card" style="text-align: center; color: #e74c3c;">❌ Error: ' + (error.error || 'Unknown error') + '</div>';
                    }
                } catch (error) {
                    resultDiv.innerHTML = '<div class="stat-card" style="text-align: center; color: #e74c3c;">❌ Network error: ' + error.message + '</div>';
                }
            }
            
            async function downloadReport(filename) {
                window.location.href = '/api/report/download/' + filename + '?api_key={api_key}';
            }
            
            async function deleteReport(filename, rowElement) {
                if (!confirm('Delete report ' + filename + '?')) return;
                try {
                    const response = await fetch('/api/report/delete/' + filename, {
                        method: 'DELETE',
                        headers: { 'X-API-Key': '{api_key}' }
                    });
                    if (response.ok) {
                        rowElement.remove();
                    } else {
                        alert('Failed to delete');
                    }
                } catch (error) {
                    alert('Error: ' + error.message);
                }
            }
        </script>
    </body>
    </html>
    '''
    
    # Generate rows
    def get_severity_class(severity):
        classes = {'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low'}
        return classes.get(severity, '')
    
    alerts_rows = ''.join([
        f"<tr><td>{a['alert_time'][:19]}</td><td>{a.get('node_name', '-')}</td>"
        f"<td>{a.get('alert_type', '-')[:25]}</td>"
        f"<td class='{get_severity_class(a.get('severity', ''))}'>{a.get('severity', '-')}</td>"
        f"<td>{a.get('file_path', '-').split('/')[-1][:35]}</td>"
        f"<td>{a.get('user_name', '-')}</td>"
        f"<td>{a.get('risk_score', 0):.0%}</td></tr>"
        for a in recent_alerts[:30]
    ])
    
    nodes_rows = ''.join([
        f"<tr><td>{n['node_name']}</td><td>{n.get('node_group', '-')}</td>"
        f"<td>{n.get('ip_address', '-')}</td><td>{n.get('last_seen', '-')[:19]}</td>"
        f"<td><span class='badge badge-{n.get('status', 'inactive')}'>{n.get('status', 'unknown')}</span></td>"
        f"<td>{n.get('version', '-')}</td></tr>"
        for n in nodes
    ])
    
    reports_rows = ''.join([
        f"<tr><td>{r['report_name']}</td><td>{r.get('report_type', '-')}</td>"
        f"<td>{r.get('format', '-').upper()}</td><td>{r.get('generated_at', '-')[:19]}</td>"
        f"<td>{r.get('file_size', 0) // 1024 if r.get('file_exists') else '-'} KB</td>"
        f"<td><button class='btn btn-primary btn-sm' onclick='downloadReport(\"{r['report_name']}\")'>Download</button> "
        f"<button class='btn btn-danger btn-sm' onclick='deleteReport(\"{r['report_name']}\", this.parentElement.parentElement)'>Delete</button></td></tr>"
        for r in reports[:20]
    ])
    
    node_options = ''.join([
        f"<option value='{n['node_name']}'>{n['node_name']}</option>"
        for n in nodes
    ])
    
    return html.format(
        active_nodes=stats['active_nodes'],
        total_alerts=stats['total_alerts'],
        recent_alerts=stats['recent_alerts_24h'],
        total_events=stats.get('total_file_events', 0),
        alerts_rows=alerts_rows,
        nodes_rows=nodes_rows,
        reports_rows=reports_rows,
        node_options=node_options,
        api_key=NetworkConfig.API_KEY
    )


def main():
    """Start central server"""
    print(f"""
╔══════════════════════════════════════════════════════════════════════════════╗
║                         SmartFileGuard Central Server v2.1.0                  ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Server URL:  http://{NetworkConfig.SERVER_HOST}:{NetworkConfig.SERVER_PORT}                    ║
║  Dashboard:   http://{NetworkConfig.SERVER_HOST}:{NetworkConfig.SERVER_PORT}/dashboard          ║
║  API Key:     {NetworkConfig.API_KEY[:30]}...                                        ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  📊 Report Endpoints:                                                        ║
║    GET/POST  /api/report/alerts      - Generate alerts report                ║
║    GET/POST  /api/report/file-history - Generate file history report         ║
║    GET       /api/report/summary     - Generate summary report               ║
║    GET       /api/report/list        - List all reports                      ║
║    GET       /api/report/download    - Download report                       ║
║    DELETE    /api/report/delete      - Delete report                         ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  📁 Reports are saved in: central_reports/                                   ║
╚══════════════════════════════════════════════════════════════════════════════╝
    """)
    
    logger.info(f"Starting central server on {NetworkConfig.SERVER_HOST}:{NetworkConfig.SERVER_PORT}")
    app.run(host=NetworkConfig.SERVER_HOST, port=NetworkConfig.SERVER_PORT, debug=False, threaded=True)


if __name__ == '__main__':
    main()