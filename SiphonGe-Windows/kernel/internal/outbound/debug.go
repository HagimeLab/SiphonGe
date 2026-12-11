package outbound

import (
	"fmt"
	"log"
	"os"
)

// Debug 打开后会把拨号链路每个阶段的结果打到 stderr，用于定位"能连但连不通"的节点。
var Debug bool

// visionRaw 用于实验：跳过 Vision 帧封装，直接发裸流（协议允许，服务端会放行）。
var visionRaw = os.Getenv("PV_VISION_RAW") == "1"

func dbg(format string, args ...any) {
	if Debug {
		log.Printf("[dial] "+format, args...)
	}
}

func dbgErr(stage string, err error) error {
	if Debug && err != nil {
		log.Printf("[dial] %s 失败: %v", stage, err)
	}
	return err
}

var _ = fmt.Sprintf
