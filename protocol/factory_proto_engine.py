import struct

class FactoryProtoEngine:
    # =====================================================================
    # 🏎️ 1. SGP (StateGram Protocol) 명세 [16 Bytes 고정]
    # =====================================================================
    # ! : 네트워크 바이트 정렬 (Big-Endian) -> 이기종 간 패딩 크래시 방지
    # H : proto_cl   (2 Bytes, Unsigned Short) -> 0x01(SGP) + 장비 분류
    # B : battery    (1 Byte, Unsigned Char)   -> 배터리 잔량 (0~100)
    # B : state_code (1 Byte, Unsigned Char)   -> 장비 상태 플래그
    # 8s: device_id  (8 Bytes, Char Array)     -> 엣지 자산 고유 식별 ID
    # f : telemetry  (4 Bytes, Float)          -> 고주파 가변 센서 데이터 (좌표/진동 등)
    # 총합: 2 + 1 + 1 + 8 + 4 = 16 BytesSGP_FORMAT = "!HBB8sf"
    SGP_SIZE = 16

    # =====================================================================
    # 🔒 2. SigSP (Signal System Protocol) 명세 [32 Bytes 고정 헤더 + 가변 페이로드]
    # =====================================================================
    # !  : 네트워크 바이트 정렬 (Big-Endian)
    # B  : proto_num    (1 Byte, Unsigned Char) -> 0x02(SigSP) 고정
    # B  : signal_code  (1 Byte, Unsigned Char) -> 리눅스 커널 스타일 제어 시그널
    # H  : param_len    (2 Bytes, Unsigned Short)-> 가변 페이로드 길이
    # 8s : auth_token   (8 Bytes, Char Array)   -> 경량 인증 및 Connection ID 역할 수행
    # 8s : authz_mask   (8 Bytes, Char Array)   -> 인가 권한 등급 가드레일
    # 12s: reserved     (12 Bytes, Char Array)  -> 메모리 8배수 정렬용 패딩 영역
    # 총합: 1 + 1 + 2 + 8 + 8 + 12 = 32 Bytes    SIGSP_FORMAT = "!BBH8s8s12s"
    SIGSP_SIZE = 32

    PROTO_SGP_CODE = 0x01
    PROTO_SIGSP_CODE = 0x02

    # =====================================================================
    # 🏎️ SGP (StateGram) 레이어
    # =====================================================================
    @classmethod
    def pack_sgp(cls, domain_class: int, battery: int, state_code: int, device_id: str, telemetry: float) -> bytes:
        proto_cl = (cls.PROTO_SGP_CODE << 8) | (domain_class & 0xFF)
        dev_id_bytes = device_id.encode('utf-8')[:8].ljust(8, b'\x00')
        return struct.pack(cls.SGP_FORMAT, proto_cl, battery, state_code, dev_id_bytes, telemetry)

    @classmethod
    def unpack_sgp(cls, packet_bytes: bytes) -> dict:
        if len(packet_bytes) < cls.SGP_SIZE:
            raise ValueError("🚨 [SGP Error] 인입된 패킷이 16바이트 SGP 규격보다 작습니다.")
            
        # 실제 네트워크 버퍼에서 정확히 16바이트만 잘라서 언패킹 진행
        proto_cl, battery, state_code, dev_id_bytes, telemetry = struct.unpack(
            cls.SGP_FORMAT, packet_bytes[:cls.SGP_SIZE]
        )
        
        proto_num = (proto_cl >> 8) & 0xFF
        domain_class = proto_cl & 0xFF
        
        if proto_num != cls.PROTO_SGP_CODE:
            raise ValueError("🚨 [Protocol Mismatch] SGP 패킷이 아닙니다.")

        return {
            "protocol": "SGP (StateGram)",
            "domain_class": hex(domain_class),
            "battery": battery,
            "state_code": hex(state_code),
            "device_id": dev_id_bytes.decode('utf-8').rstrip('\x00'),
            "telemetry": round(telemetry, 4)
        }

    # =====================================================================
    # 🔒 SigSP (Signal System) 레이어 (물리 다중 장비 소켓 통신 최적화)
    # =====================================================================
    @classmethod
    def pack_sigsp(cls, signal_code: int, auth_token: str, authz_mask: str, payload: str = "") -> bytes:
        """가변 페이로드 바이트 결합 및 헤더 크기 동적 동기화 구현"""
        payload_bytes = payload.encode('utf-8')
        param_len = len(payload_bytes)
        
        auth_bytes = auth_token.encode('utf-8')[:8].ljust(8, b'\x00')
        authz_bytes = authz_mask.encode('utf-8')[:8].ljust(8, b'\x00')
        reserved_bytes = b'\x00' * 12
        
        # 1. 32바이트 고정 철갑 헤더 생성
        header = struct.pack(
            cls.SIGSP_FORMAT, cls.PROTO_SIGSP_CODE, signal_code, param_len, 
            auth_bytes, authz_bytes, reserved_bytes
        )
        
        # 2. 헤더 뒤에 가변 데이터그램 페이로드를 바이트 레벨에서 물리 결합하여 리턴
        return header + payload_bytes

    @classmethod
    def unpack_sigsp(cls, packet_bytes: bytes) -> dict:
        """네트워크 버퍼의 쓰레기 공간(Null바이트 오염)을 차단하는 슬라이싱 파서"""
        if len(packet_bytes) < cls.SIGSP_SIZE:
            raise ValueError("🚨 [SigSP Error] 인입된 패킷이 32바이트 최소 헤더 규격보다 작습니다.")
            
        # 1. 먼저 정확히 앞의 32바이트 헤더만 해제
        header_bytes = packet_bytes[:cls.SIGSP_SIZE]
        proto_num, signal_code, param_len, auth_bytes, authz_bytes, _ = struct.unpack(
            cls.SIGSP_FORMAT, header_bytes
        )
        
        if proto_num != cls.PROTO_SIGSP_CODE:
            raise ValueError("🚨 [Protocol Mismatch] SigSP 패킷이 아닙니다.")
            
        # 2. [🔥 핵심 수정] 소켓 버퍼(1024)에 남은 가변 페이로드 데이터 중, 
        # param_len 규격 크기만큼만 정확히 슬라이싱하여 쓰레기값 혼입 원천 차단
        payload_start = cls.SIGSP_SIZE
        payload_end = payload_start + param_len
        payload_bytes = packet_bytes[payload_start:payload_end]
        
        return {
            "protocol": "SigSP (SysSig)",
            "signal_code": hex(signal_code),
            "param_len": param_len,
            "auth_token": auth_bytes.decode('utf-8').rstrip('\x00'),
            "authz_mask": authz_bytes.decode('utf-8').rstrip('\x00'),
            "payload": payload_bytes.decode('utf-8')
        }