#!/usr/bin/env python3
"""
Client launcher for SmartFileGuard
Run this on each PC to connect to central server
"""

import os
import sys
import json
import time
import signal
import logging
import platform
import argparse
from pathlib import Path

# Add current directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import SystemConfig
from core import ForensicDatabase, FileMonitor, RealTimeHandler
from collectors import AuditDataCollector
from alerts import EmailAlertSystem
from network_config import NetworkConfig
from network_client import NetworkClient, AlertForwarder
from ransomware_detector import RansomwareDetector

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - [CLIENT] - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('smartfileguard_client.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Check for watchdog
try:
    from watchdog.observers import Observer
    WATCHDOG_AVAILABLE = True
except ImportError:
    WATCHDOG_AVAILABLE = False
    logger.warning("watchdog not available - real-time monitoring disabled")


class SmartFileGuardClient:
    """Client version of SmartFileGuard that forwards to central server"""
    
    def __init__(self, node_name: str = None, central_server: str = None):
        # Override config if provided
        if node_name:
            NetworkConfig.NODE_NAME = node_name
        if central_server:
            NetworkConfig.CENTRAL_SERVER = central_server
        
        logger.info(f"Starting SmartFileGuard Client v{SystemConfig.VERSION}")
        logger.info(f"Node: {NetworkConfig.NODE_NAME}")
        logger.info(f"Group: {NetworkConfig.NODE_GROUP}")
        logger.info(f"Central Server: {NetworkConfig.get_server_url()}")
        
        # Create directories
        os.makedirs('reports', exist_ok=True)
        os.makedirs('db_backups', exist_ok=True)
        
        # Initialize components
        self.db = ForensicDatabase()
        self.audit_collector = AuditDataCollector()
        self.file_monitor = FileMonitor(self.db)
        self.email_alert = EmailAlertSystem()
        
        # Network components
        self.network_client = NetworkClient()
        self.alert_forwarder = AlertForwarder(self.network_client)
        
        # Register with central server
        self.network_client.register_node(
            version=SystemConfig.VERSION,
            os_info=platform.platform()
        )
        
        # Real-time monitoring
        self.observer = None
        self.handler = None
        
        # Runtime state
        self.running = False
        self.scan_count = 0
        self.start_time = time.time()
        
        # Initialize ransomware detector
        try:
            self.ransomware_detector = RansomwareDetector(
                db=self.db,
                alert_callback=self._on_ransomware_alert
            )
            logger.info("Ransomware detection layer active")
        except ImportError:
            self.ransomware_detector = None
            logger.info("Ransomware detection not available")
        
        logger.info("Client initialized successfully")
    
    def _on_ransomware_alert(self, alert: Dict):
        """Handle ransomware alert"""
        logger.critical(f"RANSOMWARE DETECTED: {alert['primary_detection']}")
        
        # Forward to central server
        self.alert_forwarder.forward_alert({
            'change_type': 'RANSOMWARE_DETECTION',
            'file_path': alert['trigger_file'],
            'risk_level': alert['severity'],
            'risk_score': alert['confidence'],
            'details': alert
        })
        
        # Print alert
        print("\n" + "🔴" * 40)
        print(f"🚨 RANSOMWARE DETECTED on {NetworkConfig.NODE_NAME}!")
        print(f"   Type: {alert['primary_detection']}")
        print(f"   Confidence: {alert['confidence']:.1%}")
        print(f"   Action: {alert['recommended_action']}")
        print("🔴" * 40)
    
    def run_single_scan(self):
        """Run a single scan"""
        logger.info("Running single scan...")
        self.scan_count += 1
        
        files_scanned = 0
        
        audit_data = self.audit_collector.collect_audit_data('SYSTEM_SCAN', 'SCAN')
        
        # Scan system paths
        for path in SystemConfig.MONITOR_PATHS:
            if os.path.exists(path):
                if os.path.isfile(path):
                    files_scanned += 1
                    snapshot = self.file_monitor.scan_file(path, audit_data)
                    self._forward_if_changed(snapshot, audit_data)
                else:
                    for root, _, files in os.walk(path):
                        for file in files:
                            file_path = os.path.join(root, file)
                            files_scanned += 1
                            snapshot = self.file_monitor.scan_file(file_path, audit_data)
                            self._forward_if_changed(snapshot, audit_data)
        
        # Scan custom paths
        rules = self.file_monitor.load_user_rules()
        for item in rules.get('monitor_paths', []):
            custom_path = item['path']
            if os.path.exists(custom_path):
                if os.path.isfile(custom_path):
                    files_scanned += 1
                    snapshot = self.file_monitor.scan_file(custom_path, audit_data)
                    self._forward_if_changed(snapshot, audit_data)
                else:
                    recursive = item.get('recursive', False)
                    for root, _, files in os.walk(custom_path):
                        for file in files:
                            file_path = os.path.join(root, file)
                            files_scanned += 1
                            snapshot = self.file_monitor.scan_file(file_path, audit_data)
                            self._forward_if_changed(snapshot, audit_data)
                        if not recursive:
                            break
        
        logger.info(f"Scan complete: {files_scanned} files checked")
        return {"files_scanned": files_scanned}
    
    def _forward_if_changed(self, snapshot, audit_data):
        """Forward change event if file changed"""
        if snapshot and snapshot.hash_sha256:
            # This is a simplified check - actual change detection happens in scan_file
            pass
    
    def start_realtime_monitoring(self):
        """Start real-time monitoring"""
        if not WATCHDOG_AVAILABLE:
            logger.warning("Cannot start real-time monitoring")
            return False
        
        try:
            from watchdog.observers import Observer
            
            # Create custom handler that forwards to central server
            class ForwardingHandler(RealTimeHandler):
                def __init__(self, monitor, audit_collector, forwarder):
                    super().__init__(monitor, audit_collector)
                    self.forwarder = forwarder
                
                def on_modified(self, event):
                    if not event.is_directory:
                        # Forward file modification
                        self.forwarder.forward_file_event({
                            'file_path': event.src_path,
                            'change_type': 'MODIFIED',
                            'user_name': self.audit_collector._get_current_user()
                        })
                        super().on_modified(event)
                
                def on_created(self, event):
                    if not event.is_directory:
                        self.forwarder.forward_file_event({
                            'file_path': event.src_path,
                            'change_type': 'CREATED',
                            'user_name': self.audit_collector._get_current_user()
                        })
                        super().on_created(event)
            
            self.handler = ForwardingHandler(
                self.file_monitor, 
                self.audit_collector,
                self.alert_forwarder
            )
            self.observer = Observer()
            
            # Monitor system paths
            for path in SystemConfig.MONITOR_PATHS:
                if os.path.exists(path):
                    self.observer.schedule(self.handler, path, recursive=True)
                    logger.info(f"Watching: {path}")
            
            # Monitor custom paths
            rules = self.file_monitor.load_user_rules()
            for item in rules.get('monitor_paths', []):
                custom_path = item['path']
                if os.path.exists(custom_path):
                    recursive = item.get('recursive', False)
                    self.observer.schedule(self.handler, custom_path, recursive=recursive)
                    logger.info(f"Watching custom: {custom_path}")
            
            self.observer.start()
            logger.info("Real-time monitoring started")
            return True
            
        except Exception as e:
            logger.error(f"Failed to start monitoring: {e}")
            return False
    
    def stop_realtime_monitoring(self):
        """Stop real-time monitoring"""
        if self.observer:
            self.observer.stop()
            self.observer.join()
            logger.info("Real-time monitoring stopped")
        
        if self.handler:
            self.handler.stop()
    
    def run_continuous(self):
        """Run continuous monitoring"""
        self.running = True
        
        print(f"\n{' SMARTFILEGUARD CLIENT ':=^60}")
        print(f"Node: {NetworkConfig.NODE_NAME}")
        print(f"Group: {NetworkConfig.NODE_GROUP}")
        print(f"Central Server: {NetworkConfig.get_server_url()}")
        print("Press Ctrl+C to stop\n")
        
        realtime_active = self.start_realtime_monitoring()
        
        try:
            while self.running:
                scan_start = time.time()
                self.run_single_scan()
                
                # Display status
                runtime = time.time() - self.start_time
                print(f"\n{' STATUS ':-^60}")
                print(f"Node: {NetworkConfig.NODE_NAME}")
                print(f"Runtime: {int(runtime//3600):02d}:{int((runtime%3600)//60):02d}:{int(runtime%60):02d}")
                print(f"Scans: {self.scan_count}")
                print(f"Online: {'✅' if self.network_client.is_online else '❌'}")
                print('-' * 60)
                
                # Sleep
                scan_duration = time.time() - scan_start
                sleep_time = max(1, SystemConfig.FILE_SCAN_INTERVAL - scan_duration)
                time.sleep(sleep_time)
                
        except KeyboardInterrupt:
            logger.info("Shutdown requested")
        finally:
            self.stop_realtime_monitoring()
            self.network_client.stop()
            logger.info("Client stopped")
    
    def interactive_menu(self):
        """Interactive menu for client"""
        while True:
            print(f"\n{' SmartFileGuard Client v' + SystemConfig.VERSION + ' ':=^60}")
            print(f"Node: {NetworkConfig.NODE_NAME}")
            print(f"Server: {NetworkConfig.get_server_url()}")
            print("-" * 60)
            print("1. Run single scan")
            print("2. Start continuous monitoring")
            print("3. View recent alerts (local)")
            print("4. Check file history")
            print("5. Verify hash chains")
            print("6. Send test alert to central server")
            print("7. Show network status")
            print("8. Add custom monitoring rule")
            print("9. List custom rules")
            print("10. Exit")
            print("=" * 60)
            
            choice = input("\nSelect option (1-10): ").strip()
            
            if choice == '1':
                self.run_single_scan()
                input("\nPress Enter to continue...")
                
            elif choice == '2':
                self.run_continuous()
                
            elif choice == '3':
                alerts = self.db.get_recent_alerts()
                if alerts:
                    print(f"\n{' Recent Alerts ':-^60}")
                    for alert in alerts[:10]:
                        print(f"\nTime: {alert['alert_time']}")
                        print(f"Type: {alert['alert_type']}")
                        print(f"Severity: {alert['severity']}")
                        print(f"File: {os.path.basename(alert['file_path'])}")
                else:
                    print("\nNo recent alerts")
                input("\nPress Enter to continue...")
                
            elif choice == '4':
                file_path = input("Enter file path: ").strip()
                if file_path and os.path.exists(file_path):
                    history = self.db.get_file_history(file_path)
                    if history:
                        print(f"\n{' File History ':-^60}")
                        for event in history[:10]:
                            print(f"\nTime: {event['event_time']}")
                            print(f"Change: {event['change_type']}")
                            print(f"User: {event.get('user_name', 'Unknown')}")
                            print(f"Risk: {event.get('risk_score', 0):.1%}")
                    else:
                        print("No history found")
                else:
                    print("File not found")
                input("\nPress Enter to continue...")
                
            elif choice == '5':
                print("\nVerifying hash chains...")
                results = self.file_monitor.verify_hash_chains()
                print(f"\nVerified: {results['verified']}")
                print(f"Tampered: {results['tampered']}")
                print(f"Errors: {results['errors']}")
                input("\nPress Enter to continue...")
                
            elif choice == '6':
                print("\nSending test alert...")
                test_alert = {
                    'change_type': 'TEST_ALERT',
                    'file_path': 'test.txt',
                    'risk_level': 'MEDIUM',
                    'risk_score': 0.5,
                    'user_name': 'test_user',
                    'process_name': 'test_process'
                }
                if self.alert_forwarder.forward_alert(test_alert):
                    print("✅ Test alert sent to central server")
                else:
                    print("❌ Failed to send alert (server offline?)")
                input("\nPress Enter to continue...")
                
            elif choice == '7':
                print(f"\n{' Network Status ':-^60}")
                print(f"Node: {NetworkConfig.NODE_NAME}")
                print(f"Group: {NetworkConfig.NODE_GROUP}")
                print(f"Server URL: {NetworkConfig.get_server_url()}")
                print(f"Online: {'✅ Connected' if self.network_client.is_online else '❌ Offline'}")
                print(f"Queued Items: {self.network_client.offline_queue.qsize()}")
                print(f"API Key: {NetworkConfig.API_KEY[:10]}...")
                input("\nPress Enter to continue...")
                
            elif choice == '8':
                self._add_custom_rule_interactive()
                input("\nPress Enter to continue...")
                
            elif choice == '9':
                self._list_custom_rules()
                input("\nPress Enter to continue...")
                
            elif choice == '10':
                print("\nGoodbye!")
                break
            
            else:
                print("Invalid choice")
    
    def _add_custom_rule_interactive(self):
        """Interactive rule addition"""
        print(f"\n{' ADD CUSTOM RULE ':-^60}")
        
        path = input("Enter file/folder path to monitor: ").strip()
        if not path:
            print("❌ No path provided")
            return
        
        abs_path = os.path.abspath(path)
        
        if not os.path.exists(abs_path):
            print(f"❌ Path does not exist: {abs_path}")
            return
        
        try:
            score_input = input("Enter risk score (0.0 to 1.0, default 0.5): ").strip()
            score = float(score_input) if score_input else 0.5
            if score < 0 or score > 1:
                print("❌ Score must be between 0.0 and 1.0")
                return
        except ValueError:
            print("❌ Invalid score")
            return
        
        recursive = False
        if os.path.isdir(abs_path):
            rec = input("Monitor folder recursively? (y/N): ").strip().lower()
            recursive = (rec == 'y')
        
        # Load and save rules
        rules_file = 'user_rules.json'
        rules = {'monitor_paths': [], 'risk_scores': {}}
        
        if os.path.exists(rules_file):
            try:
                with open(rules_file, 'r') as f:
                    rules = json.load(f)
            except:
                pass
        
        new_rule = {
            'path': abs_path,
            'score': score,
            'recursive': recursive,
            'type': 'folder' if os.path.isdir(abs_path) else 'file'
        }
        
        rules['monitor_paths'] = [r for r in rules['monitor_paths'] if r['path'] != abs_path]
        rules['monitor_paths'].append(new_rule)
        
        if os.path.isfile(abs_path):
            rules['risk_scores'][abs_path] = score
        
        with open(rules_file, 'w') as f:
            json.dump(rules, f, indent=4)
        
        print(f"\n✅ Added rule for: {abs_path}")
        print(f"   Risk score: {score}")
    
    def _list_custom_rules(self):
        """List custom rules"""
        print(f"\n{' CUSTOM RULES ':-^60}")
        
        rules_file = 'user_rules.json'
        if not os.path.exists(rules_file):
            print("No custom rules defined.")
            return
        
        try:
            with open(rules_file, 'r') as f:
                rules = json.load(f)
        except:
            print("❌ Error reading rules")
            return
        
        if not rules.get('monitor_paths'):
            print("No custom rules defined.")
            return
        
        for i, rule in enumerate(rules['monitor_paths'], 1):
            print(f"\n{i}. [{rule.get('type', 'unknown').upper()}] {rule['path']}")
            print(f"   Risk: {rule['score']}")
            if rule.get('recursive'):
                print(f"   Recursive: Yes")


def main():
    """Main entry point"""
    parser = argparse.ArgumentParser(description='SmartFileGuard Client')
    parser.add_argument('--node', help='Node name (default: hostname)')
    parser.add_argument('--server', help='Central server address (e.g., 192.168.1.100)')
    parser.add_argument('--group', help='Node group name')
    parser.add_argument('--daemon', action='store_true', help='Run as daemon')
    parser.add_argument('--scan', action='store_true', help='Run single scan')
    
    args = parser.parse_args()
    
    # Override config
    if args.node:
        NetworkConfig.NODE_NAME = args.node
    if args.server:
        NetworkConfig.CENTRAL_SERVER = args.server
    if args.group:
        NetworkConfig.NODE_GROUP = args.group
    
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║         SmartFileGuard Client v{SystemConfig.VERSION}                        ║
╠══════════════════════════════════════════════════════════════╣
║  Node: {NetworkConfig.NODE_NAME:<44} ║
║  Group: {NetworkConfig.NODE_GROUP:<44} ║
║  Server: {NetworkConfig.get_server_url():<44} ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    client = SmartFileGuardClient()
    
    if args.daemon:
        client.run_continuous()
    elif args.scan:
        client.run_single_scan()
    else:
        client.interactive_menu()


if __name__ == "__main__":
    main()