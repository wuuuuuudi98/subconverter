package emit

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
)

const (
	templateSourceBuiltin  = "builtin"
	templateSourceOverride = "override"
	templateSourceCustom   = "custom"
	maxTemplateSize        = 2 << 20
)

type TemplateInfo struct {
	Target    string    `json:"target"`
	Name      string    `json:"name"`
	Source    string    `json:"source"`
	IsDefault bool      `json:"is_default"`
	UpdatedAt time.Time `json:"updated_at"`
}

type TemplateDetail struct {
	TemplateInfo
	Content      string   `json:"content"`
	Placeholders []string `json:"placeholders"`
}

type ResolvedTemplate struct {
	target string
	name   string
	entry  *templateEntry
}

func (rt ResolvedTemplate) Name() string { return rt.name }
func (rt ResolvedTemplate) Valid() bool  { return rt.entry != nil }

type TemplateReloadPlan struct {
	reg              *templateRegistry
	baseGen          uint64
	requestedDefault string
}

func (p *TemplateReloadPlan) Commit() error {
	if p == nil || p.reg == nil {
		return errors.New("template reload plan is not prepared")
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	if storeGen == p.baseGen {
		publishRegistryLocked(p.reg)
		return nil
	}
	fresh, err := buildTemplateRegistry(TemplateDir(), currentDefaultLocked())
	if err != nil {
		return err
	}
	if req := strings.ToLower(strings.TrimSpace(p.requestedDefault)); req != "" {
		k := req
		if k == "default" {
			k = DefaultTemplate
		}
		if !isValidTemplateName(k) || !templateExistsAny(fresh, k) {
			return fmt.Errorf("requested default template %q no longer exists", k)
		}
		fresh.defaultName = k
	}
	if strings.TrimSpace(p.requestedDefault) == "" && fresh.defaultName != p.reg.defaultName {
		return fmt.Errorf("default template %q no longer exists", p.reg.defaultName)
	}
	publishRegistryLocked(fresh)
	return nil
}

func (p *TemplateReloadPlan) DefaultName() string {
	if p == nil || p.reg == nil {
		return DefaultTemplate
	}
	return p.reg.defaultName
}

type templateEntry struct {
	raw       string
	compiled  compiledTmpl
	source    string
	updatedAt time.Time

	modulesOnce sync.Once
	modules     TemplateModules
	modulesJSON []byte
	modulesGzip []byte
	modulesETag string
}

type targetTemplates struct {
	ext   string
	items map[string]*templateEntry
}

type templateRegistry struct {
	targets     map[string]*targetTemplates
	defaultName string
}

type builtinSource struct {
	ext  string
	fsys embed.FS
	dir  string
}

var (
	activeTemplates atomic.Pointer[templateRegistry]
	storeDirVal     atomic.Value
	storeMu         sync.Mutex
	storeGen        uint64
	builtinSources  = map[string]builtinSource{}
	validators      sync.Map
	templateNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	templateOrder   = []string{"mihomo", "singbox", "surge", "loon", "quanx", "surfboard"}
)

func TemplateTargets() []string {
	return append([]string(nil), templateOrder...)
}

func isTemplateTarget(target string) bool {
	for _, t := range templateOrder {
		if t == target {
			return true
		}
	}
	return false
}

func isValidTemplateName(name string) bool {
	return name != "" && name != "default" && templateNameRe.MatchString(name)
}

func defaultTemplateExt(kind string) string {
	switch kind {
	case "mihomo":
		return ".yaml"
	case "singbox":
		return ".json"
	default:
		return ".conf"
	}
}

func normalizeTemplateExt(ext string) string {
	ext = strings.TrimSpace(ext)
	if ext != "" && !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	return ext
}

func extForTarget(kind string) string {
	if bs, ok := builtinSources[kind]; ok && bs.ext != "" {
		return bs.ext
	}
	if reg := activeTemplates.Load(); reg != nil {
		if tt := reg.targets[kind]; tt != nil && tt.ext != "" {
			return tt.ext
		}
	}
	return defaultTemplateExt(kind)
}

func publishRegistryLocked(reg *templateRegistry) {
	activeTemplates.Store(reg)
	storeGen++
}

func currentDefaultLocked() string {
	if reg := activeTemplates.Load(); reg != nil && reg.defaultName != "" {
		return reg.defaultName
	}
	return DefaultTemplate
}

func initTemplateSystem() {
	storeDirVal.Store("")
	builtinSources["mihomo"] = builtinSource{ext: ".yaml", fsys: templateFS, dir: "templates/mihomo"}
	for _, kind := range []string{"surge", "loon", "quanx", "surfboard"} {
		builtinSources[kind] = builtinSource{ext: ".conf", fsys: templateFS, dir: "templates/" + kind}
	}
	reg, err := buildTemplateRegistry("", DefaultTemplate)
	if err == nil {
		activeTemplates.Store(reg)
	}
}

func RegisterBuiltinFS(kind, ext string, fsys embed.FS, dir string) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || dir == "" {
		return
	}
	ext = normalizeTemplateExt(ext)
	if ext == "" {
		ext = defaultTemplateExt(kind)
	}
	cleanDir := path.Clean(strings.TrimPrefix(strings.TrimSpace(dir), "/"))
	if cleanDir == "." || strings.HasPrefix(cleanDir, "..") {
		return
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	builtinSources[kind] = builtinSource{ext: ext, fsys: fsys, dir: cleanDir}
	if reg, err := buildTemplateRegistry(TemplateDir(), currentDefaultLocked()); err == nil {
		publishRegistryLocked(reg)
	}
}

func RegisterValidator(kind string, fn func(content string) error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		return
	}
	if fn == nil {
		validators.Delete(kind)
		return
	}
	validators.Store(kind, fn)
}

func InitTemplateStore(dir, defaultName string) error {
	storeMu.Lock()
	defer storeMu.Unlock()
	dir = strings.TrimSpace(dir)
	if dir != "" {
		dir = filepath.Clean(dir)
	}
	reg, err := buildTemplateRegistry(dir, defaultName)
	if err != nil {
		return err
	}
	storeDirVal.Store(dir)
	publishRegistryLocked(reg)
	return nil
}

func PrepareReloadTemplates(requestedDefault string) (*TemplateReloadPlan, error) {
	storeMu.Lock()
	defer storeMu.Unlock()
	base := storeGen
	reg, err := buildTemplateRegistry(TemplateDir(), currentDefaultLocked())
	if err != nil {
		return nil, err
	}
	if req := strings.ToLower(strings.TrimSpace(requestedDefault)); req != "" {
		k := req
		if k == "default" {
			k = DefaultTemplate
		}
		if !isValidTemplateName(k) {
			return nil, fmt.Errorf("invalid template name %q", requestedDefault)
		}
		if !templateExistsAny(reg, k) {
			return nil, fmt.Errorf("template %q does not exist", k)
		}
		reg.defaultName = k
	}
	return &TemplateReloadPlan{reg: reg, baseGen: base, requestedDefault: requestedDefault}, nil
}

func ReloadTemplates() error {
	return ReloadTemplatesWithDefault("")
}

func ReloadTemplatesWithDefault(requestedDefault string) error {
	storeMu.Lock()
	defer storeMu.Unlock()
	reg, err := buildTemplateRegistry(TemplateDir(), currentDefaultLocked())
	if err != nil {
		return err
	}
	if req := strings.ToLower(strings.TrimSpace(requestedDefault)); req != "" {
		k := req
		if k == "default" {
			k = DefaultTemplate
		}
		if !isValidTemplateName(k) {
			return fmt.Errorf("invalid template name %q", requestedDefault)
		}
		if !templateExistsAny(reg, k) {
			return fmt.Errorf("template %q does not exist", k)
		}
		reg.defaultName = k
	}
	publishRegistryLocked(reg)
	return nil
}

func DefaultTemplateName() string {
	if reg := activeTemplates.Load(); reg != nil && reg.defaultName != "" {
		return reg.defaultName
	}
	return DefaultTemplate
}

func EffectiveDefaultTemplateFor(target string) string {
	target = strings.ToLower(strings.TrimSpace(target))
	reg := activeTemplates.Load()
	if reg == nil {
		return DefaultTemplate
	}
	return effectiveDefaultFor(reg, target)
}

func effectiveDefaultFor(reg *templateRegistry, target string) string {
	def := reg.defaultName
	if def == "" {
		def = DefaultTemplate
	}
	tt := reg.targets[target]
	if tt == nil {
		return def
	}
	if _, ok := tt.items[def]; ok {
		return def
	}
	if _, ok := tt.items[DefaultTemplate]; ok {
		return DefaultTemplate
	}
	if len(tt.items) == 0 {
		return DefaultTemplate
	}
	names := make([]string, 0, len(tt.items))
	for n := range tt.items {
		names = append(names, n)
	}
	sort.Strings(names)
	return names[0]
}

func TemplateDir() string {
	s, _ := storeDirVal.Load().(string)
	return s
}

func SetDefaultTemplate(name string) error {
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" || k == "default" {
		k = DefaultTemplate
	}
	if !isValidTemplateName(k) {
		return fmt.Errorf("invalid template name %q", name)
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	reg := activeTemplates.Load()
	if reg == nil || !templateExistsAny(reg, k) {
		return fmt.Errorf("template %q does not exist", k)
	}
	next := &templateRegistry{targets: reg.targets, defaultName: k}
	publishRegistryLocked(next)
	return nil
}

func isYAMLTemplateKind(kind string) bool { return kind == "mihomo" }

func compileForKind(kind, raw string) compiledTmpl {
	return compileTemplate(raw, isYAMLTemplateKind(kind))
}

func isSymlinkMode(m os.FileMode) bool {
	return m&os.ModeSymlink != 0 || m&os.ModeIrregular != 0
}

func openSafeRoot(dir string, create bool) (*os.Root, bool, error) {
	absRoot, err := filepath.Abs(dir)
	if err != nil {
		return nil, false, fmt.Errorf("resolve template root: %w", err)
	}
	parentPath := filepath.Dir(absRoot)
	base := filepath.Base(absRoot)
	if parentPath == absRoot || base == "" || base == "." || base == string(filepath.Separator) {
		root, err := os.OpenRoot(absRoot)
		if err != nil {
			if !create && os.IsNotExist(err) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("open template root %s: %w", absRoot, err)
		}
		return root, true, nil
	}
	if create {
		if mkErr := os.MkdirAll(parentPath, 0o755); mkErr != nil {
			return nil, false, fmt.Errorf("create template parent dir: %w", mkErr)
		}
	}
	parentRoot, err := os.OpenRoot(parentPath)
	if err != nil {
		if !create && os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open template parent dir %s: %w", parentPath, err)
	}
	defer parentRoot.Close()

	info, err := parentRoot.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			if !create {
				return nil, false, nil
			}
			if mkErr := parentRoot.Mkdir(base, 0o755); mkErr != nil && !os.IsExist(mkErr) {
				return nil, false, fmt.Errorf("create template root: %w", mkErr)
			}
			info, err = parentRoot.Lstat(base)
			if err != nil {
				return nil, false, fmt.Errorf("stat template root: %w", err)
			}
		} else {
			return nil, false, fmt.Errorf("stat template root: %w", err)
		}
	}
	if isSymlinkMode(info.Mode()) || !info.IsDir() {
		return nil, false, fmt.Errorf("template root %s must be a regular directory", absRoot)
	}
	root, err := parentRoot.OpenRoot(base)
	if err != nil {
		return nil, false, fmt.Errorf("open template root %s: %w", absRoot, err)
	}
	return root, true, nil
}

func openSafeTargetRoot(root *os.Root, target string, create bool) (*os.Root, bool, error) {
	info, err := root.Lstat(target)
	if err != nil {
		if os.IsNotExist(err) {
			if !create {
				return nil, false, nil
			}
			if mkErr := root.Mkdir(target, 0o755); mkErr != nil && !os.IsExist(mkErr) {
				return nil, false, fmt.Errorf("create template dir %s: %w", target, mkErr)
			}
			info, err = root.Lstat(target)
			if err != nil {
				return nil, false, fmt.Errorf("stat template dir %s: %w", target, err)
			}
		} else {
			return nil, false, fmt.Errorf("stat template dir %s: %w", target, err)
		}
	}
	if isSymlinkMode(info.Mode()) || !info.IsDir() {
		return nil, false, fmt.Errorf("template dir %s must be a regular directory", target)
	}
	sub, err := root.OpenRoot(target)
	if err != nil {
		return nil, false, fmt.Errorf("open template dir %s: %w", target, err)
	}
	return sub, true, nil
}

func readBoundedFromRoot(sub *os.Root, fname string) ([]byte, time.Time, error) {
	linfo, err := sub.Lstat(fname)
	if err != nil {
		return nil, time.Time{}, err
	}
	if isSymlinkMode(linfo.Mode()) || !linfo.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("template file %s must be a regular file", fname)
	}
	if linfo.Size() > maxTemplateSize {
		return nil, time.Time{}, fmt.Errorf("template file %s exceeds %d bytes limit", fname, maxTemplateSize)
	}
	f, err := sub.Open(fname)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	if !finfo.Mode().IsRegular() {
		return nil, time.Time{}, fmt.Errorf("template file %s must be a regular file", fname)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxTemplateSize+1))
	if err != nil {
		return nil, time.Time{}, err
	}
	if len(data) > maxTemplateSize {
		return nil, time.Time{}, fmt.Errorf("template file %s exceeds %d bytes limit", fname, maxTemplateSize)
	}
	return data, finfo.ModTime(), nil
}

func writeFileAtomicInRoot(sub *os.Root, fname string, data []byte) error {
	var rb [8]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return fmt.Errorf("generate temp filename: %w", err)
	}
	tmpName := ".tmpl-" + hex.EncodeToString(rb[:]) + ".tmp"
	f, err := sub.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("create temp template file: %w", err)
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = sub.Rename(tmpName, fname)
	}
	if werr != nil {
		_ = sub.Remove(tmpName)
		return fmt.Errorf("write template file: %w", werr)
	}
	return nil
}

func buildTemplateRegistry(dir, desiredDefault string) (*templateRegistry, error) {
	reg := &templateRegistry{targets: make(map[string]*targetTemplates, len(templateOrder)+len(builtinSources))}
	kindsSet := make(map[string]bool, len(templateOrder)+len(builtinSources))
	for _, k := range templateOrder {
		kindsSet[k] = true
	}
	for k := range builtinSources {
		kindsSet[k] = true
	}
	kinds := make([]string, 0, len(kindsSet))
	for k := range kindsSet {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)

	var root *os.Root
	var rootExists bool
	if dir != "" {
		var err error
		root, rootExists, err = openSafeRoot(dir, false)
		if err != nil {
			return nil, err
		}
		if root != nil {
			defer root.Close()
		}
	}

	for _, kind := range kinds {
		ext := defaultTemplateExt(kind)
		tt := &targetTemplates{items: make(map[string]*templateEntry)}
		if bs, ok := builtinSources[kind]; ok {
			ext = bs.ext
			entries, err := bs.fsys.ReadDir(bs.dir)
			if err == nil {
				for _, de := range entries {
					fname := de.Name()
					if de.IsDir() || !strings.HasSuffix(fname, ext) {
						continue
					}
					name := strings.TrimSuffix(fname, ext)
					if !isValidTemplateName(name) {
						continue
					}
					data, rerr := bs.fsys.ReadFile(path.Join(bs.dir, fname))
					if rerr != nil {
						continue
					}
					raw := strings.ReplaceAll(string(data), "\r\n", "\n")
					tt.items[name] = &templateEntry{raw: raw, compiled: compileForKind(kind, raw), source: templateSourceBuiltin}
				}
			}
		}
		tt.ext = ext
		if rootExists && root != nil {
			sub, subExists, serr := openSafeTargetRoot(root, kind, false)
			if serr != nil {
				return nil, serr
			}
			if subExists {
				err := func() error {
					defer sub.Close()
					dirFile, derr := sub.Open(".")
					if derr != nil {
						return fmt.Errorf("open template dir %s: %w", kind, derr)
					}
					defer dirFile.Close()
					dentries, rerr := dirFile.ReadDir(-1)
					if rerr != nil {
						return fmt.Errorf("read template dir %s: %w", kind, rerr)
					}
					for _, de := range dentries {
						fname := de.Name()
						if de.IsDir() || !strings.HasSuffix(fname, ext) {
							continue
						}
						name := strings.TrimSuffix(fname, ext)
						if !isValidTemplateName(name) {
							continue
						}
						data, mod, berr := readBoundedFromRoot(sub, fname)
						if berr != nil {
							return fmt.Errorf("read template %s/%s: %w", kind, fname, berr)
						}
						raw := strings.ReplaceAll(string(data), "\r\n", "\n")
						if strings.TrimSpace(raw) == "" {
							return fmt.Errorf("template %s/%s must not be empty", kind, fname)
						}
						if verr := precheckTemplate(kind, raw); verr != nil {
							return fmt.Errorf("validate template %s/%s: %w", kind, fname, verr)
						}
						src := templateSourceCustom
						if _, exists := tt.items[name]; exists {
							src = templateSourceOverride
						}
						tt.items[name] = &templateEntry{raw: raw, compiled: compileForKind(kind, raw), source: src, updatedAt: mod}
					}
					return nil
				}()
				if err != nil {
					return nil, err
				}
			}
		}
		reg.targets[kind] = tt
	}
	def := strings.ToLower(strings.TrimSpace(desiredDefault))
	if !isValidTemplateName(def) || !templateExistsAny(reg, def) {
		def = DefaultTemplate
	}
	reg.defaultName = def
	return reg, nil
}

func templateExistsAny(reg *templateRegistry, name string) bool {
	for _, tt := range reg.targets {
		if _, ok := tt.items[name]; ok {
			return true
		}
	}
	return false
}

func getCompiledTemplate(kind, name string) (compiledTmpl, bool) {
	reg := activeTemplates.Load()
	if reg == nil || reg.targets[kind] == nil {
		return compiledTmpl{}, false
	}
	e, ok := reg.targets[kind].items[name]
	if !ok {
		return compiledTmpl{}, false
	}
	return e.compiled, true
}

func NormalizeTemplate(raw string) (string, bool) {
	reg := activeTemplates.Load()
	if reg == nil {
		return "", false
	}
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" || k == "default" {
		return reg.defaultName, true
	}
	if templateExistsAny(reg, k) {
		return k, true
	}
	return "", false
}

func NormalizeTemplateFor(target, raw string) (string, bool) {
	rt, ok := ResolveTemplateFor(target, raw)
	if !ok {
		return "", false
	}
	return rt.name, true
}

func ResolveTemplateFor(target, raw string) (ResolvedTemplate, bool) {
	target = strings.ToLower(strings.TrimSpace(target))
	k := strings.ToLower(strings.TrimSpace(raw))
	reg := activeTemplates.Load()
	if reg == nil || reg.targets[target] == nil {
		return ResolvedTemplate{}, false
	}
	items := reg.targets[target].items
	if k == "" || k == "default" {
		eff := effectiveDefaultFor(reg, target)
		if e, ok := items[eff]; ok {
			return ResolvedTemplate{target: target, name: eff, entry: e}, true
		}
		return ResolvedTemplate{}, false
	}
	if e, ok := items[k]; ok {
		return ResolvedTemplate{target: target, name: k, entry: e}, true
	}
	return ResolvedTemplate{}, false
}

func SaveTemplate(target, name, content string) error {
	target = strings.ToLower(strings.TrimSpace(target))
	if !isTemplateTarget(target) {
		return fmt.Errorf("invalid template target %q", target)
	}
	if !isValidTemplateName(name) {
		if name == "default" {
			return fmt.Errorf("template name %q is reserved", name)
		}
		return fmt.Errorf("invalid template name %q: must match ^[a-z0-9][a-z0-9_-]{0,63}$", name)
	}
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("template content must not be empty")
	}
	if len(content) > maxTemplateSize {
		return fmt.Errorf("template content exceeds %d bytes limit", maxTemplateSize)
	}
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if err := precheckTemplate(target, content); err != nil {
		return err
	}

	storeMu.Lock()
	defer storeMu.Unlock()
	dir := TemplateDir()
	if dir == "" {
		return fmt.Errorf("template store directory is not initialized")
	}
	root, _, err := openSafeRoot(dir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	sub, _, err := openSafeTargetRoot(root, target, true)
	if err != nil {
		return err
	}
	defer sub.Close()

	fname := name + extForTarget(target)
	var prevData []byte
	var hadPrev bool
	if linfo, lerr := sub.Lstat(fname); lerr == nil {
		if isSymlinkMode(linfo.Mode()) || !linfo.Mode().IsRegular() {
			return fmt.Errorf("template file %s/%s must be a regular file", target, fname)
		}
		prevData, _, err = readBoundedFromRoot(sub, fname)
		if err != nil {
			return err
		}
		hadPrev = true
	} else if !os.IsNotExist(lerr) {
		return fmt.Errorf("stat template file: %w", lerr)
	}

	if err := writeFileAtomicInRoot(sub, fname, []byte(content)); err != nil {
		return err
	}
	reg, berr := buildTemplateRegistry(dir, currentDefaultLocked())
	if berr != nil {
		var rbErr error
		if hadPrev {
			rbErr = writeFileAtomicInRoot(sub, fname, prevData)
		} else {
			rbErr = sub.Remove(fname)
		}
		if rbErr != nil {
			return fmt.Errorf("%w (rollback failed: %v)", berr, rbErr)
		}
		return berr
	}
	publishRegistryLocked(reg)
	return nil
}

func DeleteTemplate(target, name string) (restoredBuiltin bool, err error) {
	target = strings.ToLower(strings.TrimSpace(target))
	if !isTemplateTarget(target) {
		return false, fmt.Errorf("invalid template target %q", target)
	}
	if !isValidTemplateName(name) {
		return false, fmt.Errorf("invalid template name %q", name)
	}

	storeMu.Lock()
	defer storeMu.Unlock()
	reg := activeTemplates.Load()
	if reg == nil || reg.targets[target] == nil {
		return false, fmt.Errorf("template %s/%s not found", target, name)
	}
	e, ok := reg.targets[target].items[name]
	if !ok {
		return false, fmt.Errorf("template %s/%s not found", target, name)
	}
	if e.source == templateSourceBuiltin {
		return false, fmt.Errorf("template %s/%s is builtin only and cannot be deleted", target, name)
	}
	dir := TemplateDir()
	if dir == "" {
		return false, fmt.Errorf("template store directory is not initialized")
	}
	root, rootExists, err := openSafeRoot(dir, false)
	if err != nil {
		return false, err
	}
	if !rootExists || root == nil {
		return false, fmt.Errorf("template disk file %s/%s does not exist", target, name)
	}
	defer root.Close()
	sub, subExists, err := openSafeTargetRoot(root, target, false)
	if err != nil {
		return false, err
	}
	if !subExists {
		return false, fmt.Errorf("template disk file %s/%s does not exist", target, name)
	}
	defer sub.Close()

	fname := name + extForTarget(target)
	prevData, _, rerr := readBoundedFromRoot(sub, fname)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return false, fmt.Errorf("template disk file %s/%s does not exist", target, name)
		}
		return false, fmt.Errorf("read template file before delete: %w", rerr)
	}
	if err := sub.Remove(fname); err != nil {
		return false, fmt.Errorf("delete template file: %w", err)
	}
	newReg, berr := buildTemplateRegistry(dir, reg.defaultName)
	if berr != nil {
		if rbErr := writeFileAtomicInRoot(sub, fname, prevData); rbErr != nil {
			return false, fmt.Errorf("%w (rollback failed: %v)", berr, rbErr)
		}
		return false, berr
	}
	publishRegistryLocked(newReg)
	return e.source == templateSourceOverride, nil
}

func ListTemplates(target string) []TemplateInfo {
	target = strings.ToLower(strings.TrimSpace(target))
	reg := activeTemplates.Load()
	if reg == nil {
		return []TemplateInfo{}
	}
	targets := []string{target}
	if target == "" {
		targets = TemplateTargets()
	}
	out := make([]TemplateInfo, 0, 16)
	for _, t := range targets {
		tt := reg.targets[t]
		if tt == nil {
			continue
		}
		effDef := effectiveDefaultFor(reg, t)
		names := make([]string, 0, len(tt.items))
		for n := range tt.items {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			ri, rj := builtinTemplateRank(names[i]), builtinTemplateRank(names[j])
			if ri != rj {
				return ri < rj
			}
			return names[i] < names[j]
		})
		for _, n := range names {
			e := tt.items[n]
			out = append(out, TemplateInfo{
				Target:    t,
				Name:      n,
				Source:    e.source,
				IsDefault: n == effDef,
				UpdatedAt: e.updatedAt,
			})
		}
	}
	return out
}

func builtinTemplateRank(name string) int {
	switch name {
	case TemplateBalanced:
		return 0
	case TemplateRegion:
		return 1
	case TemplateWhitelist:
		return 2
	case TemplateMinimal:
		return 3
	default:
		return 10
	}
}

func GetTemplate(target, name string) (TemplateDetail, bool) {
	target = strings.ToLower(strings.TrimSpace(target))
	reg := activeTemplates.Load()
	if reg == nil || reg.targets[target] == nil {
		return TemplateDetail{}, false
	}
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" || k == "default" {
		k = effectiveDefaultFor(reg, target)
	}
	e, ok := reg.targets[target].items[k]
	if !ok {
		return TemplateDetail{}, false
	}
	return TemplateDetail{
		TemplateInfo: TemplateInfo{
			Target:    target,
			Name:      k,
			Source:    e.source,
			IsDefault: k == effectiveDefaultFor(reg, target),
			UpdatedAt: e.updatedAt,
		},
		Content:      e.raw,
		Placeholders: extractTemplatePlaceholders(e.raw),
	}, true
}

func getTemplateEntry(target, name string) (string, *templateEntry, bool) {
	target = strings.ToLower(strings.TrimSpace(target))
	reg := activeTemplates.Load()
	if reg == nil || reg.targets[target] == nil {
		return "", nil, false
	}
	k := strings.ToLower(strings.TrimSpace(name))
	if k == "" || k == "default" {
		k = effectiveDefaultFor(reg, target)
	}
	e, ok := reg.targets[target].items[k]
	if !ok {
		return "", nil, false
	}
	return k, e, true
}

func GetTemplateRaw(target, name string) (string, bool) {
	_, e, ok := getTemplateEntry(target, name)
	if !ok {
		return "", false
	}
	return e.raw, true
}

func compressBestGzip(raw []byte) []byte {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil
	}
	if _, err := zw.Write(raw); err != nil {
		return nil
	}
	if err := zw.Close(); err != nil {
		return nil
	}
	return buf.Bytes()
}

func computeETag(raw []byte) string {
	sum := sha256.Sum256(raw)
	return `"` + hex.EncodeToString(sum[:12]) + `"`
}

func encodeModulesPayload(m TemplateModules) ([]byte, []byte, string) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, nil, ""
	}
	return raw, compressBestGzip(raw), computeETag(raw)
}

func extractTemplatePlaceholders(raw string) []string {
	set := make(map[string]struct{})
	for rest := raw; ; {
		i := strings.Index(rest, "{{")
		if i < 0 {
			break
		}
		rest = rest[i+2:]
		j := strings.Index(rest, "}}")
		if j < 0 {
			break
		}
		inner := rest[:j]
		valid := inner != ""
		for k := 0; k < len(inner); k++ {
			c := inner[k]
			if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
				valid = false
				break
			}
		}
		if valid {
			set["{{"+inner+"}}"] = struct{}{}
		}
		rest = rest[j+2:]
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func hasLineInConfSection(rendered, wantSection, wantLine string) bool {
	curSec := ""
	for _, line := range strings.Split(rendered, "\n") {
		tr := strings.TrimSpace(line)
		if tr == "" || strings.HasPrefix(tr, "#") || strings.HasPrefix(tr, ";") {
			continue
		}
		if strings.HasPrefix(tr, "[") && strings.HasSuffix(tr, "]") {
			curSec = strings.ToLower(strings.TrimSpace(tr[1 : len(tr)-1]))
			continue
		}
		if curSec == wantSection && tr == wantLine {
			return true
		}
	}
	return false
}

func precheckTemplate(target, content string) error {
	switch target {
	case "mihomo":
		if !strings.Contains(content, "{{PROXIES}}") {
			return fmt.Errorf("mihomo template must include {{PROXIES}} placeholder")
		}
		ct := compileTemplate(content, true)
		dummy := []model.Proxy{
			{Type: model.ProxySS, Name: "dummy-node-1", Server: "127.0.0.1", Port: 8388, SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "dummy"}},
			{Type: model.ProxyHTTP, Name: "HK dummy-2", Server: "127.0.0.2", Port: 8080, HTTP: &model.HTTPConfig{}},
		}
		rendered := renderMihomoCompiled(ct, dummy, []string{"dummy-node-1", "HK dummy-2"}, nil)
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
			return fmt.Errorf("mihomo template YAML validation failed: %w", err)
		}
		if len(doc) == 0 {
			return fmt.Errorf("mihomo template renders to an empty document")
		}
		proxies, ok := doc["proxies"].([]any)
		if !ok || len(proxies) < 2 {
			return fmt.Errorf("mihomo template must render {{PROXIES}} into top-level proxies list")
		}
		foundDummy := false
		for _, item := range proxies {
			if m, ok := item.(map[string]any); ok && m["name"] == "dummy-node-1" && m["server"] == "127.0.0.1" {
				foundDummy = true
				break
			}
		}
		if !foundDummy {
			return fmt.Errorf("mihomo template proxies list did not receive rendered nodes")
		}
	case "surge", "loon", "quanx", "surfboard":
		if !strings.Contains(content, "{{PROXIES}}") {
			return fmt.Errorf("%s template must include {{PROXIES}} placeholder", target)
		}
		wantSec := "proxy"
		dummyLine := "dummy-node-1 = http, 127.0.0.1, 8080"
		if target == "quanx" {
			wantSec = "server_local"
			dummyLine = "http=127.0.0.1:8080, tag=dummy-node-1"
		}
		ct := compileForKind(target, content)
		nb := surgeNodesBuild{
			proxyLines:    []string{dummyLine},
			exportedNames: []string{"dummy-node-1"},
		}
		rendered := renderConfCompiled(ct, nb, "", confRenderOpts{
			csv: func(items []string) string { return strings.Join(items, ", ") },
			regionLn: func(name string, members []string) string {
				return name + " = url-test, " + strings.Join(members, ", ")
			},
		})
		if !hasLineInConfSection(rendered, wantSec, dummyLine) {
			return fmt.Errorf("%s template must place {{PROXIES}} inside [%s] section", target, wantSec)
		}
	}
	v, ok := validators.Load(target)
	if !ok {
		return nil
	}
	fn, ok := v.(func(string) error)
	if !ok || fn == nil {
		return nil
	}
	if err := fn(content); err != nil {
		return fmt.Errorf("%s template validation failed: %w", target, err)
	}
	return nil
}

func readStoredTemplate(kind, name string) (string, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	if raw, ok := GetTemplateRaw(kind, name); ok {
		return raw, nil
	}
	return "", fmt.Errorf("unknown template %q for %s", name, kind)
}
