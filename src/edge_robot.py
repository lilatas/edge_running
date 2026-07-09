import socket
import threading
import time
import sys
import os

# 상위 디렉토리의 protocol 패키지를 참조하기 위한 경로 추가
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol.factory_proto_engine import FactoryProtoEngine

class EdgeAGVRobot:
    def __init__(self, device_id: str, gateway_ip: str = "127.0.0.1", telemetry_port: int = 5001, signal_port: int = 5002):
        self.device_id = device_id
        self.gateway_ip = gateway_ip
        self.telemetry_port = telemetry_port  # SGP (UDP 발송 타겟 포트)
        self.signal_port = signal_port        # SigSP (UDP 수신 리슨 포트)
        
        # 로봇 기본 물리 상태 초기화
        self.battery = 100
        self.state_code = 0x01  # 0x01: RUNNING (초기 가동 상태)
        self.domain_class = 0x11 # 0x11: 물류/AGV 장비 클래스 코드
        self.telemetry_data = 0.0 # 실시간 주행 속도 (m/s)
        
        self.is_running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        
        # SigSP 검증을 위한 로봇 소지 토큰 (임시 고정값)
        self.my_auth_token = "AUTH_CLK"
        self.my_authz_mask = "AUTHZ_OP"

    def start(self):
        """로봇 내부 멀티스레드 가동 루프"""
        print(f"🤖 [AGV-{self.device_id}] 시스템 가동 시작...")
        print(f"📡 SGP 송신 타겟 -> {self.gateway_ip}:{self.telemetry_port}")
        print(f"🔒 SigSP 시그널 수신 대기 -> UDP 포트 {self.signal_port}")
        
        # 1. 백그라운드 레이어: 외부 강제 제어 시그널(SigSP) 리너 스레드 가동
        signal_thread = threading.Thread(target=self._listen_signals, daemon=True)
        signal_thread.start()
        
        # 2. 메인 오퍼레이션 레이어: 물리 공정 및 SGP 고주파 텔레메트리 스트리밍 (0.5초 주기)
        try:
            while self.is_running:
                self._update_physical_simulation()
                self._send_stategram()
                time.sleep(0.5)
        except KeyboardInterrupt:
            print(f"\n🛑 [AGV-{self.device_id}] 작업자에 의해 시뮬레이션이 종료되었습니다.")
        finally:
            self.sock.close()

    def _update_physical_simulation(self):
        """로봇의 물리적 상태 변동 시뮬레이션 (배터리 소모 및 속도 변화)"""
        if self.state_code == 0x01:  # RUNNING 상태일 때만 이동 및 배터리 소모
            self.telemetry_data = 1.2  # 정상 주행 속도 1.2 m/s
            self.battery = max(0, self.battery - 1)  # 주기당 배터리 1%씩 감소
            
            if self.battery <= 15:
                # 배터리 잔량 15% 이하 시 로봇 스스로 경고 플래그 전환 [P-2-3]
                self.state_code = 0x02  # 0x02: LOW_BATT (배터리 경고 모드)
                
        elif self.state_code == 0x13:  # SUSPEND (일시 정지 상태)
            self.telemetry_data = 0.0  # 속도 즉각 정지
            # 정지 중에는 배터리 방전 소모 극소화 (변동 없음)
            
        elif self.state_code == 0x21:  # BSS_DOCKING (배터리 스테이션 이동 상태)
            self.telemetry_data = 0.8  # 안전 진입 속도로 감속
            self.battery = max(0, self.battery - 1)

    def _send_stategram(self):
        """[SGP over UDP] 16바이트 경량 상태 데이터그램 초고속 스트리밍"""
        try:
            packet = FactoryProtoEngine.pack_sgp(
                domain_class=self.domain_class,
                battery=self.battery,
                state_code=self.state_code,
                device_id=self.device_id,
                telemetry=self.telemetry_data
            )
            self.sock.sendto(packet, (self.gateway_ip, self.telemetry_port))
        except Exception as e:
            print(f"🚨 [SGP Transmit Error] 패킷 방출 실패: {e}")

    def _listen_signals(self):
        """[SigSP over UDP] 경량 철갑 제어 시그널 백그라운드 수신 및 커널 인터럽트 처리"""
        listen_sock = socket.socket(socket.AF_INET, socket.socket.SOCK_DGRAM)
        listen_sock.bind(("0.0.0.0", self.signal_port))
        
        while self.is_running:
            try:
                data, addr = listen_sock.recvfrom(1024)
                # 32바이트 철갑 헤더 해제
                sig_data = FactoryProtoEngine.unpack_sigsp(data)
                
                # [🛡️ 제로 트러스트 1차 방어] 토큰 및 인가 권한 유효성 검증
                if sig_data["auth_token"] != self.my_auth_token or sig_data["authz_mask"] != self.my_authz_mask:
                    print(f"⚠️ [Security Dropped] 정당하지 않은 제어 시그널 차단됨 (인증 세션 오류)")
                    continue
                
                # [⚙️ 커널 스타일 인터럽트 분기 처리]
                signal_code = int(sig_data["signal_code"], 16)
                
                if signal_code == 0x09:    # SIG_SYS_HALT (비상 잠금)
                    print(f"🚨 [🔥 Emergency Interrupt] SIG_SYS_HALT 수신! 모든 물리 모터를 강제 셧다운합니다.")
                    self.state_code = 0x03  # FAULT
                    self.telemetry_data = 0.0
                    self.is_running = False
                    
                elif signal_code == 0x13:  # SIG_SYS_SUSPEND (일시 정지)
                    print(f"⏸️ [Signal Interface] SIG_SYS_SUSPEND 수신. 공정을 일시 중단하고 제자리 대기합니다.")
                    self.state_code = 0x13
                    
                elif signal_code == 0x12:  # SIG_SYS_RESUME (작업 재개)
                    print(f"▶️ [Signal Interface] SIG_SYS_RESUME 수신. 중단되었던 공정 라인 주행을 재개합니다.")
                    self.state_code = 0x01
                    
                elif signal_code == 0x21:  # SIG_BSS_DOCK (배터리 스테이션 강제 도킹 명령)
                    print(f"🔋 [BSS Interface] SIG_BSS_DOCK 수신! 현재 공정을 이탈하여 배터리 교환소로 자율 이동합니다.")
                    self.state_code = 0x21
                    
                elif signal_code == 0x22:  # SIG_SWAP_START (배터리 핫스왑 물리 교환 시작)
                    print(f"⚡ [BSS Interface] SIG_SWAP_START 수신. 배터리 팩 고정 락을 해제하고 교환을 시작합니다.")
                    time.sleep(2)  # 물리적 탈착 소요 시간 시뮬레이션
                    self.battery = 100  # 완충 배터리로 리셋
                    print(f"✨ [BSS Interface] 배터리 자동 교환 완료! 시스템 정상 가동 상태로 복귀합니다.")
                    self.state_code = 0x01

            except Exception as e:
                if self.is_running:
                    print(f"🚨 [SigSP Engine Error] 시그널 처리 중 예외 발생: {e}")

if __name__ == "__main__":
    # 로봇 고유 ID 'AGV_0001'로 로컬 시뮬레이션 실행
    # 터미널에서 구동 시 게이트웨이 허브가 켜져 있으면 통신 연동이 시작됩니다.
    robot = EdgeAGVRobot(device_id="AGV_0001")
    robot.start()