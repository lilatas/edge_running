import socket
import threading
import time
import sys
import os

# 상위 디렉토리의 protocol 패키지를 참조하기 위한 경로 추가
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol.factory_proto_engine import FactoryProtoEngine

class FactoryGatewayHub:
    def __init__(self, telemetry_port: int = 5001, robot_signal_port: int = 5002):
        self.telemetry_port = telemetry_port      # SGP 수신용 UDP 포트
        self.robot_signal_port = robot_signal_port  # 로봇의 SigSP 리슨 포트
        
        self.is_running = True
        
        # [🛡️ 경량 QUIC 메커니즘 반영] IP가 바뀌어도 device_id 기준으로 장비를 추적 및 관리
        self.connected_robots = {} 
        
        # 게이트웨이가 사용하는 철갑 시그널용 인증/인가 토큰
        self.auth_token = "AUTH_CLK"
        self.authz_mask = "AUTHZ_OP"

    def start(self):
        """게이트웨이 관제 서버 가동"""
        print("☁️ [Gateway Hub] 스마트팩토리 관제 게이트웨이 가동 시작...")
        print(f"📥 SGP 상태그램 수신 대기 -> UDP 포트 {self.telemetry_port}")
        
        # SGP 패킷을 고속 논블로킹으로 수신할 UDP 소켓 바인딩
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", self.telemetry_port))
        
        while self.is_running:
            try:
                data, addr = sock.recvfrom(1024)
                # 16바이트 SGP 경량 패킷 해제
                sgp_data = FactoryProtoEngine.unpack_sgp(data)
                
                device_id = sgp_data["device_id"]
                robot_ip = addr[0]
                
                # [QUIC-like Connection Migration 역추적] 
                # 로봇의 IP가 바뀌더라도 device_id 매핑 테이블을 갱신하여 세션 유실 차단
                if device_id not in self.connected_robots or self.connected_robots[device_id]['ip'] != robot_ip:
                    print(f"🔄 [Connection Migration] 로봇 [{device_id}]의 네트워크 경로 감지 -> {robot_ip}")
                
                self.connected_robots[device_id] = {
                    'ip': robot_ip,
                    'battery': sgp_data["battery"],
                    'state': sgp_data["state_code"],
                    'last_seen': time.time()
                }
                
                # 실시간 관제 로그 출력 (SGP의 극도로 가벼운 16B 대역폭 증명)
                print(f"📊 [SGP 수신] ID: {device_id} | 배터리: {sgp_data['battery']}% | 상태: {sgp_data['state_code']} | 텔레메트리: {sgp_data['telemetry']}")
                
                # [⚙️ 자율 오퍼레이션 트리거] 배터리가 15% 이하이고, 아직 조치 중이 아니라면 BSS 공정 가동
                if sgp_data["battery"] <= 15 and sgp_data["state_code"] == "0x1":
                    # 메인 루프가 멈추지 않도록 배터리 교환 시그널 제어 순서는 별도 스레드로 찢어서 실행
                    bss_thread = threading.Thread(target=self._trigger_bss_process, args=(device_id, robot_ip), daemon=True)
                    bss_thread.start()
                    
            except Exception as e:
                print(f"🚨 [Gateway Hub Error] 패킷 처리 중 예외 발생: {e}")

    def _send_signal(self, robot_ip: str, signal_code: int, payload: str = ""):
        """[SigSP over UDP] 32바이트 철갑 제어 시그널을 특정 로봇에게 주입"""
        try:
            packet = FactoryProtoEngine.pack_sigsp(
                signal_code=signal_code,
                auth_token=self.auth_token,
                authz_mask=self.authz_mask,
                payload=payload
            )
            # 로봇의 SigSP 전용 리슨 포트(5002)로 타겟 발송
            sender_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sender_sock.sendto(packet, (robot_ip, self.robot_signal_port))
            sender_sock.close()
        except Exception as e:
            print(f"🚨 [SigSP Transmission Failed] 시그널 주입 실패: {e}")

    def _trigger_bss_process(self, device_id: str, robot_ip: str):
        """[BSS Automation Line] 배터리 자동 교환 시그널 체인 제어 알고리즘"""
        print(f"\n🔋 [🚨 BSS Automation] 로봇 [{device_id}] 배터리 한계선 진입 확인. 자율 교환 시그널 체인을 가동합니다.")
        
        # Step 1: 배터리 스테이션 이동 명령 하달 (SIG_BSS_DOCK = 0x21)
        print(f"📡 [SigSP 발송] -> [{device_id}]에게 SIG_BSS_DOCK(0x21) 시그널을 송신합니다.")
        self._send_signal(robot_ip, 0x21)
        time.sleep(4)  # 로봇이 BSS 구역까지 가상 주행하는 시간 대기
        
        # Step 2: 도킹 완료 후 배터리 물리 핫스왑 시작 명령 하달 (SIG_SWAP_START = 0x22)
        print(f"📡 [SigSP 발송] -> [{device_id}] BSS 도킹 확인. SIG_SWAP_START(0x22) 철갑 시그널을 주입합니다.")
        self._send_signal(robot_ip, 0x22)
        
        # 로봇 내부에서 완충 처리가 끝날 때까지 관제 상태 모니터링 유예

if __name__ == "__main__":
    hub = FactoryGatewayHub()
    hub.start()