// vmfb —— guest 侧的「显示输出」程序。
//
// 它承担 Android 里 SurfaceFlinger + HWC 的角色：把一帧画面交给宿主。
// 这里没有 GPU 也没有 HWC，所以直接把帧编码后写进 stdout 管道。
//
// 协议（stdout，文本头 + 二进制体，靠换行切分）：
//
//	@VMFB <width> <height> <byteLen>\n
//	<byteLen 字节 PNG>
//
// 普通日志行照常输出，宿主按 @VMFB 前缀识别帧、其余当日志。
//
// 输入方向（stdin，逐行）：
//
//	T <x> <y>      —— 触摸点，guest 坐标；对应真 Android 里 InputFlinger 的注入
//	Q              —— 退出
//
// 走管道而不是共享文件，是因为 gVisor 的 gofer 在 mmap 写回时机上没有保证，
// 帧可能到不了宿主；stdout 是同步的，每一帧写出去就一定能读到。
//
// 两种运行形态：
//  1. 存在 $ANDROID_ROOT/bin/init  → 它是 PID 1，负责拉起真正的 Android init，
//     把 init 的输出抓下来画到屏幕上（Android 启动控制台）。
//  2. 没有 Android 根            → 维持原来的静态信息画面（Alpine 验证用）。
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultW = 480
	defaultH = 854
)

var glyphs = map[rune][7]uint8{
	'A':  {0b01110, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001},
	'B':  {0b11110, 0b10001, 0b10001, 0b11110, 0b10001, 0b10001, 0b11110},
	'C':  {0b01110, 0b10001, 0b10000, 0b10000, 0b10000, 0b10001, 0b01110},
	'D':  {0b11110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b11110},
	'E':  {0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b11111},
	'F':  {0b11111, 0b10000, 0b10000, 0b11110, 0b10000, 0b10000, 0b10000},
	'G':  {0b01110, 0b10001, 0b10000, 0b10111, 0b10001, 0b10001, 0b01111},
	'H':  {0b10001, 0b10001, 0b10001, 0b11111, 0b10001, 0b10001, 0b10001},
	'I':  {0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b11111},
	'J':  {0b00111, 0b00010, 0b00010, 0b00010, 0b10010, 0b10010, 0b01100},
	'K':  {0b10001, 0b10010, 0b10100, 0b11000, 0b10100, 0b10010, 0b10001},
	'L':  {0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b10000, 0b11111},
	'M':  {0b10001, 0b11011, 0b10101, 0b10101, 0b10001, 0b10001, 0b10001},
	'N':  {0b10001, 0b11001, 0b10101, 0b10011, 0b10001, 0b10001, 0b10001},
	'O':  {0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110},
	'P':  {0b11110, 0b10001, 0b10001, 0b11110, 0b10000, 0b10000, 0b10000},
	'Q':  {0b01110, 0b10001, 0b10001, 0b10001, 0b10101, 0b10010, 0b01101},
	'R':  {0b11110, 0b10001, 0b10001, 0b11110, 0b10100, 0b10010, 0b10001},
	'S':  {0b01111, 0b10000, 0b10000, 0b01110, 0b00001, 0b00001, 0b11110},
	'T':  {0b11111, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100},
	'U':  {0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110},
	'V':  {0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01010, 0b00100},
	'W':  {0b10001, 0b10001, 0b10001, 0b10101, 0b10101, 0b11011, 0b10001},
	'X':  {0b10001, 0b10001, 0b01010, 0b00100, 0b01010, 0b10001, 0b10001},
	'Y':  {0b10001, 0b10001, 0b01010, 0b00100, 0b00100, 0b00100, 0b00100},
	'Z':  {0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b10000, 0b11111},
	'0':  {0b01110, 0b10001, 0b10011, 0b10101, 0b11001, 0b10001, 0b01110},
	'1':  {0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110},
	'2':  {0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111},
	'3':  {0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110},
	'4':  {0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010},
	'5':  {0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110},
	'6':  {0b00110, 0b01000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110},
	'7':  {0b11111, 0b00001, 0b00010, 0b00100, 0b01000, 0b01000, 0b01000},
	'8':  {0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110},
	'9':  {0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00010, 0b01100},
	':':  {0b00000, 0b00110, 0b00110, 0b00000, 0b00110, 0b00110, 0b00000},
	'.':  {0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00110, 0b00110},
	'-':  {0b00000, 0b00000, 0b00000, 0b11111, 0b00000, 0b00000, 0b00000},
	'/':  {0b00001, 0b00010, 0b00010, 0b00100, 0b01000, 0b01000, 0b10000},
	'%':  {0b11001, 0b11010, 0b00100, 0b00100, 0b01000, 0b01011, 0b10011},
	'[':  {0b01110, 0b01000, 0b01000, 0b01000, 0b01000, 0b01000, 0b01110},
	']':  {0b01110, 0b00010, 0b00010, 0b00010, 0b00010, 0b00010, 0b01110},
	'(':  {0b00010, 0b00100, 0b01000, 0b01000, 0b01000, 0b00100, 0b00010},
	')':  {0b01000, 0b00100, 0b00010, 0b00010, 0b00010, 0b00100, 0b01000},
	'_':  {0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000, 0b11111},
	'>':  {0b10000, 0b01000, 0b00100, 0b00010, 0b00100, 0b01000, 0b10000},
	'<':  {0b00001, 0b00010, 0b00100, 0b01000, 0b00100, 0b00010, 0b00001},
	'=':  {0b00000, 0b00000, 0b11111, 0b00000, 0b11111, 0b00000, 0b00000},
	'+':  {0b00000, 0b00100, 0b00100, 0b11111, 0b00100, 0b00100, 0b00000},
	',':  {0b00000, 0b00000, 0b00000, 0b00000, 0b00110, 0b00110, 0b01100},
	'*':  {0b00000, 0b10101, 0b01110, 0b11111, 0b01110, 0b10101, 0b00000},
	'!':  {0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00000, 0b00100},
	'?':  {0b01110, 0b10001, 0b00001, 0b00110, 0b00100, 0b00000, 0b00100},
	'#':  {0b01010, 0b01010, 0b11111, 0b01010, 0b11111, 0b01010, 0b01010},
	'@':  {0b01110, 0b10001, 0b10111, 0b10101, 0b10111, 0b10000, 0b01110},
	'$':  {0b00100, 0b01111, 0b10100, 0b01110, 0b00101, 0b11110, 0b00100},
	'|':  {0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100, 0b00100},
	'\'': {0b00100, 0b00100, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000},
	'"':  {0b01010, 0b01010, 0b00000, 0b00000, 0b00000, 0b00000, 0b00000},
	';':  {0b00000, 0b00110, 0b00110, 0b00000, 0b00110, 0b00110, 0b01100},
	' ':  {},
}

type canvas struct{ img *image.RGBA }

func (c *canvas) px(x, y int, r, g, b uint8) {
	if x < 0 || y < 0 || x >= c.img.Rect.Dx() || y >= c.img.Rect.Dy() {
		return
	}
	c.img.SetRGBA(x, y, color.RGBA{r, g, b, 255})
}

func (c *canvas) fill(r, g, b uint8) {
	w, h := c.img.Rect.Dx(), c.img.Rect.Dy()
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			c.img.SetRGBA(x, y, color.RGBA{r, g, b, 255})
		}
	}
}

func (c *canvas) gradient() {
	w, h := c.img.Rect.Dx(), c.img.Rect.Dy()
	for y := 0; y < h; y++ {
		t := float64(y) / float64(h-1)
		r := uint8(10 + 14*(1-t))
		g := uint8(12 + 16*(1-t))
		b := uint8(28 + 34*(1-t))
		var stripe uint8
		if (y/6)%2 == 0 {
			stripe = 3
		}
		for x := 0; x < w; x++ {
			c.img.SetRGBA(x, y, color.RGBA{r + stripe, g + stripe, b + stripe, 255})
		}
	}
}

func (c *canvas) text(x, y int, s string, scale int, r, g, b uint8) {
	cx := x
	for _, ch := range strings.ToUpper(s) {
		gl, ok := glyphs[ch]
		if !ok {
			cx += 6 * scale
			continue
		}
		for row := 0; row < 7; row++ {
			for col := 0; col < 5; col++ {
				if gl[row]&(1<<uint(4-col)) == 0 {
					continue
				}
				for dy := 0; dy < scale; dy++ {
					for dx := 0; dx < scale; dx++ {
						c.px(cx+col*scale+dx, y+row*scale+dy, r, g, b)
					}
				}
			}
		}
		cx += 6 * scale
	}
}

func (c *canvas) ring(cx, cy, radius, thick int, r, g, b uint8) {
	if radius <= 0 {
		return
	}
	inner := radius - thick
	for y := cy - radius; y <= cy+radius; y++ {
		for x := cx - radius; x <= cx+radius; x++ {
			dx, dy := x-cx, y-cy
			d2 := dx*dx + dy*dy
			if d2 > radius*radius || d2 < inner*inner {
				continue
			}
			c.px(x, y, r, g, b)
		}
	}
}

func (c *canvas) disc(cx, cy, radius int, r, g, b uint8) {
	if radius <= 0 {
		return
	}
	for y := cy - radius; y <= cy+radius; y++ {
		for x := cx - radius; x <= cx+radius; x++ {
			dx, dy := x-cx, y-cy
			if dx*dx+dy*dy > radius*radius {
				continue
			}
			c.px(x, y, r, g, b)
		}
	}
}

// ---- 系统信息 ----

func buildProp(key string) string {
	root := os.Getenv("ANDROID_ROOT")
	if root == "" {
		root = "/system"
	}
	b, err := os.ReadFile(root + "/build.prop")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+"=") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+"="))
		}
	}
	return ""
}

// guestOSName 从 guest 自己的系统信息取名字。Android 走 build.prop，
// Alpine 走 /etc/os-release —— 两者都是 guest 侧真实数据。
func guestOSName() string {
	if v := buildProp("ro.build.version.release"); v != "" {
		name := "ANDROID " + v
		if sdk := buildProp("ro.build.version.sdk"); sdk != "" {
			name += " API " + sdk
		}
		return name
	}
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				s := strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
				if s != "" {
					return strings.ToUpper(s)
				}
			}
		}
	}
	if b, err := os.ReadFile("/etc/alpine-release"); err == nil {
		return "ALPINE " + strings.TrimSpace(string(b))
	}
	return "LINUX"
}

func hasAndroidInit() bool {
	root := os.Getenv("ANDROID_ROOT")
	if root == "" {
		root = "/system"
	}
	st, err := os.Stat(root + "/bin/init")
	return err == nil && !st.IsDir()
}

// ---- 日志环形缓冲 ----

type logbuf struct {
	mu    sync.Mutex
	lines []string
	max   int
	drop  int
}

func newLogBuf(max int) *logbuf { return &logbuf{max: max} }

func (l *logbuf) add(s string) {
	s = strings.TrimRight(s, "\r\n\t ")
	for _, ch := range []string{"\x00"} {
		s = strings.ReplaceAll(s, ch, "")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if s == "" {
		return
	}
	l.lines = append(l.lines, s)
	if len(l.lines) > l.max {
		l.lines = l.lines[len(l.lines)-l.max:]
		l.drop++
	}
}

func (l *logbuf) tail(n int) ([]string, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > len(l.lines) {
		n = len(l.lines)
	}
	out := make([]string, n)
	copy(out, l.lines[len(l.lines)-n:])
	return out, l.drop
}

// ---- 拉起 Android ----

// boot 启动 Android init，返回启动结果。日志同时进缓冲和 stdout。
//
// init 必须拿 PID 1 才能完整工作，但这里 PID 1 是 vmfb 自己（因为只有
// 它持有给宿主的 stdout 管道）。所以 init 作为子进程跑：能走到哪一步
// 取决于 gVisor 实现到哪一步，走到哪一步都如实显示。
func boot(logs *logbuf) (string, *exec.Cmd) {
	// 先验 binder：Android 用户态的第一步就是拿它，没有它后面全是空谈。
	logs.add("== " + probeBinder() + " ==")

	root := os.Getenv("ANDROID_ROOT")
	if root == "" {
		root = "/system"
	}

	// Seltran guest bootstrap first: it prepares /dev/__properties__,
	// property contexts, the vendored SELinux version and the log bridge,
	// then execs /system/bin/init second_stage. Falling back to bare init is
	// kept only for images that predate the bootstrap binary.
	initPath := "/seltran/guest-init"
	initArgs := []string{initPath}
	if _, err := os.Stat(initPath); err != nil {
		initPath = root + "/bin/init"
		initArgs = []string{initPath, "second_stage"}
	}

	cmd := exec.Command(initArgs[0], initArgs[1:]...)
	cmd.Env = []string{
		"PATH=" + root + "/bin:" + root + "/xbin",
		"ANDROID_ROOT=" + root,
		"ANDROID_DATA=/data",
		"ANDROID_RUNTIME_ROOT=/apex/com.android.runtime",
		"ANDROID_TZDATA_ROOT=/apex/com.android.tzdata",
		"ANDROID_ART_ROOT=/apex/com.android.art",
		"ANDROID_I18N_ROOT=/apex/com.android.i18n",
		"BOOTCLASSPATH=/system/framework/core-oj.jar:/system/framework/core-libart.jar",
	}
	cmd.Dir = "/"

	pr, pw, err := os.Pipe()
	if err != nil {
		return "PIPE FAILED", nil
	}
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		// init 连 exec 都没走通（比如 bionic 没起来），退回 Android 自己的
		// shell：只要 sh 能跑，屏幕上就还能看到真实用户态，而不是一片黑。
		logs.add("--- exec init failed: " + err.Error() + " ---")
		sh := runShell(root, logs, "init exec failed")
		return "INIT EXEC FAIL > SHELL", sh
	}

	// 管道读端独立收，避免子进程写满阻塞。
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 4096), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			logs.add(line)
		}
	}()

	// init 若在极短时间内退出，说明它在第一阶段就被拦下了；此时退回到
	// Android 自己的 shell，至少让屏幕上出现真实的 Android 用户态输出。
	errc := make(chan error, 1)
	go func() {
		errc <- cmd.Wait()
		pw.Close()
	}()

	select {
	case err := <-errc:
		code := "unknown"
		if cmd.ProcessState != nil {
			code = strconv.Itoa(cmd.ProcessState.ExitCode())
		}
		logs.add("--- init exited early: " + code + " ---")
		if err != nil {
			logs.add("--- " + err.Error() + " ---")
		}
		sh := runShell(root, logs, code)
		return "INIT EXIT " + code + " > SHELL", sh
	case <-time.After(1500 * time.Millisecond):
		logs.add("--- init still running, pid " + strconv.Itoa(cmd.Process.Pid) + " ---")
		return "INIT PID " + strconv.Itoa(cmd.Process.Pid), cmd
	}
}

// runShell 用 Android 自己的 /system/bin/sh 跑一组自检，输出上屏。
// 这一步不需要 binder、不需要 HWC，只要 bionic 能起来就能跑。
func runShell(root string, logs *logbuf, why string) *exec.Cmd {
	script := `echo "== ANDROID USERLAND =="
echo "-- build --"
sed -n 's/^ro.build.version.release=/release=/p;s/^ro.build.version.sdk=/sdk=/p;s/^ro.build.version.security_patch=/patch=/p;s/^ro.product.device=/device=/p;s/^ro.product.cpu.abi=/abi=/p' ` + root + `/build.prop
echo "-- uname --"
uname -a
echo "-- id --"
id
echo "-- shell --"
echo "sh=$0"
ls -l ` + root + `/bin/sh
echo "-- toybox --"
` + root + `/bin/toybox --version 2>&1 || ` + root + `/bin/toybox toybox 2>&1
echo "-- core services --"
for b in init servicemanager apexd sh toybox; do
  if [ -x ` + root + `/bin/$b ]; then echo "  $b ok"; else echo "  $b MISSING"; fi
done
echo "-- selinux --"
cat /sys/fs/selinux/enforce 2>&1
ls ` + root + `/etc/init/*.rc 2>/dev/null | wc -l
echo "-- done --"
`
	cmd := exec.Command(root+"/bin/sh", "-c", script)
	cmd.Env = []string{
		"PATH=" + root + "/bin:" + root + "/xbin",
		"ANDROID_ROOT=" + root,
		"ANDROID_DATA=/data",
		"TERM=dumb",
	}
	cmd.Dir = "/"
	pr, pw, err := os.Pipe()
	if err != nil {
		logs.add("pipe failed")
		return nil
	}
	cmd.Stdout = pw
	cmd.Stderr = pw
	if err := cmd.Start(); err != nil {
		pw.Close()
		pr.Close()
		logs.add("sh exec failed: " + err.Error())
		return nil
	}
	go func() {
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 4096), 1<<20)
		for sc.Scan() {
			logs.add(sc.Text())
		}
	}()
	go func() {
		cmd.Wait()
		pw.Close()
		logs.add("--- shell exited (" + why + ") ---")
	}()
	return cmd
}

func main() {
	w, h := defaultW, defaultH
	if v := os.Getenv("VMFB_W"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			w = n
		}
	}
	if v := os.Getenv("VMFB_H"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			h = n
		}
	}

	osName := guestOSName()
	kernel := guestKernel()
	android := hasAndroidInit()

	out := bufio.NewWriterSize(os.Stdout, 1<<20)

	var mu sync.Mutex
	touchX, touchY := -1, -1
	quit := make(chan struct{})

	go func() {
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(make([]byte, 4096), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			switch {
			case line == "Q":
				close(quit)
				return
			case strings.HasPrefix(line, "T "):
				parts := strings.Fields(line[2:])
				if len(parts) >= 2 {
					x, e1 := strconv.Atoi(parts[0])
					y, e2 := strconv.Atoi(parts[1])
					if e1 == nil && e2 == nil {
						mu.Lock()
						touchX, touchY = x, y
						mu.Unlock()
					}
				}
			}
		}
	}()

	img := image.NewRGBA(image.Rect(0, 0, w, h))
	c := &canvas{img: img}
	var encBuf bytes.Buffer
	enc := &png.Encoder{CompressionLevel: png.BestSpeed}

	fmt.Fprintf(os.Stdout, "VMFB: %dx%d android=%v\n", w, h, android)
	out.Flush()

	logs := newLogBuf(200)
	bootState := "STATIC VIEW"
	var child *exec.Cmd
	if android {
		logs.add("SELTRAN: booting " + osName)
		logs.add("loader /system/bin/bootstrap/linker64")
		st, cmd := boot(logs)
		bootState = st
		child = cmd
	}

	start := time.Now()
	frame := 0
	ticker := time.NewTicker(80 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-quit:
			if child != nil && child.Process != nil {
				child.Process.Kill()
			}
			fmt.Println("VMFB: quit")
			out.Flush()
			return
		case <-ticker.C:
		}

		mu.Lock()
		tx, ty := touchX, touchY
		mu.Unlock()

		if !android {
			c.gradient()
			for x := 0; x < w; x++ {
				c.px(x, 40, 40, 46, 70)
				c.px(x, 41, 40, 46, 70)
			}
			c.text(16, 12, time.Now().Format("15:04"), 2, 210, 220, 245)
			c.text(w-92, 12, "GUEST", 2, 120, 190, 255)
			title := "SELTRAN VM"
			c.text((w-len(title)*6*3)/2, 132, title, 3, 235, 240, 252)
			c.text((w-len(osName)*6*2)/2, 180, osName, 2, 150, 200, 250)
			c.text((w-len(kernel)*6*1)/2, 208, kernel, 1, 120, 135, 170)
			phase := float64(time.Since(start).Milliseconds()%2400) / 2400.0
			c.ring(w/2, h/2, int(66+24*(1-phase)), 3, 80, 190, 255)
			c.ring(w/2, h/2, int(52+10*phase), 2, 50, 120, 180)
		} else {
			// Android 启动控制台：黑底 + 标题 + 实时日志
			c.fill(8, 10, 14)
			for x := 0; x < w; x++ {
				c.px(x, 0, 24, 140, 96)
				c.px(x, 1, 24, 140, 96)
				c.px(x, 2, 24, 140, 96)
			}
			c.text(10, 10, osName, 2, 120, 240, 170)
			c.text(10, 32, kernel, 1, 90, 120, 140)
			st := bootState
			if len(st) > 60 {
				st = st[:60]
			}
			c.text(10, 44, "PID1 VMFB > "+st, 1, 90, 120, 140)
			for x := 0; x < w; x++ {
				c.px(x, 56, 30, 44, 52)
			}

			lines, dropped := logs.tail(74)
			y := 64
			for _, ln := range lines {
				r, g, b := uint8(180), uint8(196), uint8(210)
				switch {
				case strings.HasPrefix(ln, "---"):
					r, g, b = 240, 190, 90
				case strings.HasPrefix(ln, "SELTRAN"):
					r, g, b = 80, 220, 200
				case strings.HasPrefix(ln, "=="):
					r, g, b = 120, 200, 255
				}
				// 74 字符 = 444px，留出右边距；行距 10px，字高 7px，不粘行。
				if len(ln) > 74 {
					ln = ln[:74]
				}
				c.text(8, y, ln, 1, r, g, b)
				y += 10
			}
			if dropped > 0 {
				c.text(8, y, fmt.Sprintf("(%d LINES SCROLLED OFF)", dropped), 1, 90, 100, 120)
			}
		}

		if tx >= 0 && ty >= 0 {
			c.disc(tx, ty, 16, 255, 210, 120)
			c.ring(tx, ty, 30, 2, 255, 190, 90)
		}
		line := fmt.Sprintf("UPTIME %dS  FRAME %d", int(time.Since(start).Seconds()), frame)
		c.text(8, h-12, line, 1, 90, 105, 135)

		encBuf.Reset()
		if err := enc.Encode(&encBuf, img); err != nil {
			fmt.Printf("VMFB: encode failed: %v\n", err)
			out.Flush()
			return
		}
		fmt.Fprintf(out, "@VMFB %d %d %d\n", w, h, encBuf.Len())
		out.Write(encBuf.Bytes())
		if err := out.Flush(); err != nil {
			return
		}
		frame++
	}
}
