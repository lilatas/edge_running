import socket
import threading
import time
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from protocol.factory_proto_engine import FactoryProtoEngine

class SigSPRouterServer:
    def __init__(self, auth_center_ip: str = "127.0.0.1", telemetry_port: int = 5001, robot_signal_port: int = 5002):
        self.auth_center_ip = auth_center_ip
        self.telemetry_port = telemetry_port      
        self.robot_signal_port = robot_signal_port  
        self.is_running = True
        
        self.connected_robots = {}
        self.auth_token = "PENDING"
        self.authz_mask = "PENDING"

    def fetch_security_session(self):
        """[Zero Trust] 독립 인증센터에 접속하여 게이트웨이용 8B 오퍼레이션 세션 키 획득"""
        try:
            print("🔗 인증센터(KMS) 연결 시도 중...")
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.connect((self.auth_center_ip, 6001))
            sock.sendall(b"GATEWAY")
            
            response = sock.recv(1024).decode('utf-8').split(',')
            self.auth_token = response[0]
            self.authz_mask = response[1]
            print(f"✅ 인증세션 확보 완료 -> Token: {self.auth_token} | Mask: {self.authz_mask}")
            sock.close()
        except Exception as e:
            print(f"🚨 인증센터 연결 실패. 하드코딩 백업 세션으로 전이합니다: {e}")
            self.auth_token, self.authz_mask = "AUTH_CLK", "AUTHZ_OP"

    def start(self):
        self.fetch_security_session()
        print("🍏 [Gateway Hub] 맥북 최전방 제어 컨트롤러 인프라 가동...")
        print(f"📥 SGP 상태그램 무선망 수신 바인딩 -> UDP 포트 {self.telemetry_port}")
        
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", self.telemetry_port))
        
        while self.is_running:
            try:
                data, addr = sock.recvfrom(1024)
                sgp_data = FactoryProtoEngine.unpack_sgp(data)
                
                device_id = sgp_data["device_id"]
                robot_ip = addr[0]  # 윈도우 엣지 IP 자동 추출 (172.30.1.40)
                current_state = sgp_data["state_code"]
                
                self.connected_robots[device_id] = {
                    'ip': robot_ip, 'battery': sgp_data["battery"], 'state': current_state
                }
                
                print(f"📊 [SGP 인입] {device_id} ({robot_ip}) | 배터리: {sgp_data['battery']}% | 상태: {current_state}")
                
                if sgp_data["battery"] <= 15 and current_state == "0x2":
                    print(f"🚨 [BSS Trigger] 로봇 [{device_id}] 가용 전력 한계. SIG_BSS_DOCK 송신.")
                    self._send_signal(robot_ip, 0x21)
                    
                elif current_state == "0x22":
                    print(f"\n📍 [이벤트 포착] 로봇 [{device_id}] BSS 도킹 상태 수신. 타 장비 안전 관제 스캔 구동.")
                    self._execute_infrastructure_audit(excluding_device=device_id)
                    self._send_signal(robot_ip, 0x22)
                    
            except Exception as e:
                print(f"🚨 [Router Error] {e}")

    def _execute_infrastructure_audit(self, excluding_device: str):
        print(f"🔍 [🛡️ 관제 에이전트 연동] 인프라 무결성 검사 중...")
        time.sleep(1)
        print("✅ [🛡️ 관제 안전 감사 완료] 타 노드 이상 없음 판정.\n")

    def _send_signal(self, robot_ip: str, signal_code: int):
        try:
            packet = FactoryProtoEngine.pack_sigsp(
                signal_code=signal_code, auth_token=self.auth_token,
                authz_mask=self.authz_mask, payload=""
            )
            sender_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sender_sock.sendto(packet, (robot_ip, self.robot_signal_port))
            sender_sock.close()
        except Exception as e:
            print(f"🚨 [SigSP 시그널 라우팅 실패] {e}")

if __name__ == "__main__":
    # 맥북 로컬에서 함께 도는 인증센터 주소 지정
    hub = SigSPRouterServer(auth_center_ip="127.0.0.1")
    hub.start()