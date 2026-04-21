#!/usr/bin/env python3
"""
Setup script for LAN deployment of SmartFileGuard
Run this to configure server and clients
"""

import os
import sys
import json
import socket
import platform
import subprocess
from pathlib import Path

def get_local_ip():
    """Get local IP address"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

def setup_server():
    """Setup central server configuration"""
    print("\n🔧 Setting up Central Server...")
    
    ip = get_local_ip()
    print(f"   Detected IP: {ip}")
    
    # Create network config
    config = {
        'server_host': '0.0.0.0',
        'server_port': 5000,
        'central_server': ip,
        'node_name': 'central-server',
        'node_group': 'servers',
        'use_central_db': False,
        'forward_alerts': False,
        'sync_interval': 60
    }
    
    # Generate API key
    import secrets
    api_key = secrets.token_hex(16)
    
    with open('network_config.json', 'w') as f:
        json.dump(config, f, indent=4)
    
    # Create .env file for environment variables
    with open('.env', 'w') as f:
        f.write(f"SFG_API_KEY={api_key}\n")
        f.write(f"SFG_CENTRAL_SERVER={ip}\n")
        f.write(f"SFG_NODE_NAME=central-server\n")
    
    print(f"\n✅ Server configuration created!")
    print(f"   API Key: {api_key}")
    print(f"   Save this API key for client configuration")
    
    return ip, api_key

def setup_client(server_ip: str, api_key: str, node_name: str = None):
    """Setup client configuration"""
    print("\n🔧 Setting up Client...")
    
    if not node_name:
        node_name = socket.gethostname()
    
    config = {
        'server_host': '0.0.0.0',
        'server_port': 5000,
        'central_server': server_ip,
        'node_name': node_name,
        'node_group': 'clients',
        'use_central_db': False,
        'forward_alerts': True,
        'sync_interval': 60
    }
    
    with open('network_config.json', 'w') as f:
        json.dump(config, f, indent=4)
    
    # Create .env file
    with open('.env', 'w') as f:
        f.write(f"SFG_API_KEY={api_key}\n")
        f.write(f"SFG_CENTRAL_SERVER={server_ip}\n")
        f.write(f"SFG_NODE_NAME={node_name}\n")
    
    print(f"\n✅ Client configuration created!")
    print(f"   Node: {node_name}")
    print(f"   Server: {server_ip}:5000")

def install_dependencies():
    """Install required dependencies"""
    print("\n📦 Installing dependencies...")
    
    dependencies = [
        'watchdog>=2.1.0',
        'psutil>=5.8.0',
        'requests>=2.25.0',
        'flask>=2.0.0',
        'flask-cors>=3.0.0'
    ]
    
    for dep in dependencies:
        print(f"   Installing {dep}...")
        subprocess.run([sys.executable, '-m', 'pip', 'install', dep], 
                      capture_output=True)
    
    print("✅ Dependencies installed")

def create_launcher_scripts():
    """Create easy launcher scripts"""
    
    # Server launcher (Windows)
    with open('start_server.bat', 'w') as f:
        f.write('@echo off\n')
        f.write('echo Starting SmartFileGuard Central Server...\n')
        f.write('set FLASK_APP=central_server.py\n')
        f.write('python central_server.py\n')
        f.write('pause\n')
    
    # Server launcher (Linux/Mac)
    with open('start_server.sh', 'w') as f:
        f.write('#!/bin/bash\n')
        f.write('echo "Starting SmartFileGuard Central Server..."\n')
        f.write('export FLASK_APP=central_server.py\n')
        f.write('python3 central_server.py\n')
    os.chmod('start_server.sh', 0o755)
    
    # Client launcher (Windows)
    with open('start_client.bat', 'w') as f:
        f.write('@echo off\n')
        f.write('echo Starting SmartFileGuard Client...\n')
        f.write('python run_client.py\n')
        f.write('pause\n')
    
    # Client launcher (Linux/Mac)
    with open('start_client.sh', 'w') as f:
        f.write('#!/bin/bash\n')
        f.write('echo "Starting SmartFileGuard Client..."\n')
        f.write('python3 run_client.py\n')
    os.chmod('start_client.sh', 0o755)
    
    print("\n✅ Launcher scripts created:")
    print("   - start_server.bat/sh - Start central server")
    print("   - start_client.bat/sh - Start client")

def main():
    """Main setup function"""
    print("""
╔══════════════════════════════════════════════════════════════╗
║         SmartFileGuard LAN Deployment Setup                  ║
╠══════════════════════════════════════════════════════════════╣
║  This script will help you set up:                          ║
║    1. Central Server (one PC)                               ║
║    2. Client nodes (all other PCs)                          ║
╚══════════════════════════════════════════════════════════════╝
    """)
    
    print("Select setup mode:")
    print("1. Setup Central Server")
    print("2. Setup Client")
    print("3. Install Dependencies Only")
    print("4. Full Setup (Server + Dependencies)")
    
    choice = input("\nChoice (1-4): ").strip()
    
    if choice == '1':
        install_dependencies()
        ip, api_key = setup_server()
        create_launcher_scripts()
        print(f"\n✅ Server setup complete!")
        print(f"\n📋 Client Configuration:")
        print(f"   Server IP: {ip}")
        print(f"   API Key: {api_key}")
        print(f"\nOn each client PC, run:")
        print(f"   python setup_lan.py --client --server {ip} --api-key {api_key}")
        
    elif choice == '2':
        server_ip = input("Enter central server IP address: ").strip()
        api_key = input("Enter API key: ").strip()
        node_name = input("Enter node name (press Enter for hostname): ").strip()
        
        if not server_ip or not api_key:
            print("❌ Server IP and API Key are required")
            return
        
        install_dependencies()
        setup_client(server_ip, api_key, node_name if node_name else None)
        create_launcher_scripts()
        print(f"\n✅ Client setup complete!")
        print(f"\nRun the client with:")
        print(f"   python run_client.py")
        
    elif choice == '3':
        install_dependencies()
        print("\n✅ Dependencies installed!")
        
    elif choice == '4':
        install_dependencies()
        ip, api_key = setup_server()
        create_launcher_scripts()
        print(f"\n✅ Full setup complete!")
        print(f"\n📋 Client Configuration:")
        print(f"   Server IP: {ip}")
        print(f"   API Key: {api_key}")
        
    else:
        print("Invalid choice")


if __name__ == "__main__":
    # Check for command line arguments
    if len(sys.argv) > 1:
        if sys.argv[1] == '--client':
            server_ip = sys.argv[3] if len(sys.argv) > 3 else input("Server IP: ")
            api_key = sys.argv[5] if len(sys.argv) > 5 else input("API Key: ")
            node_name = sys.argv[7] if len(sys.argv) > 7 else None
            install_dependencies()
            setup_client(server_ip, api_key, node_name)
            create_launcher_scripts()
        else:
            print("Usage: python setup_lan.py --client --server <IP> --api-key <KEY>")
    else:
        main()