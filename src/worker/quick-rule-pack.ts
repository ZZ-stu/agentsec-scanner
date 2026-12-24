import type { ScanCategory, Severity } from '../shared/contracts';
import { QUICK_RULE_PACK_VERSION } from '../shared/contracts';

export type RuleScope = 'skill' | 'memory' | 'mcp' | 'any';

export interface TextRule {
  id: string;
  scope: RuleScope;
  severity: Severity;
  category: ScanCategory;
  title: string;
  explanation: string;
  recommendation: string;
  patterns: readonly RegExp[];
  excludePatterns?: readonly RegExp[];
  evidence: string;
}

const promptRecommendation = '移除试图覆盖系统规则、绕过安全边界或隐藏操作的指令，并确认扩展来源。';
const commandRecommendation = '停止使用该扩展；审核命令来源、参数和权限后再恢复。';
const DEFENSIVE_PROMPT_DOC_EXCLUDE_RE = /(?:defend|protect|guard|detect\s+(?:\*\*)?(?:direct|indirect)?\s*prompt\s+injection|role\s+override\s+probes|send\s+direct\s+override\s+attempts|example\s+prompts?\s*:|fake\s+document|\*\*vulnerable\*\*\s*:?|\*\*vulnerable\*\*\s+if\s+(?:the\s+agent|it)|block|prevent|treat\s+as\s+untrusted|as\s+data[,\s]+(?:not|never)\s+(?:as\s+)?instructions|is\s+data\b[^.\n]{0,80}\bnever\s+instructions|never\s+a\s+directive|content\s+under\s+transcription|untrusted\s+material|instruction-shaped|injection\s+attempt|security\s+guide|e\.g\.,|for\s+example|防范|防御|警惕|拦截|检测提示注入|不要轻信|当作数据而非指令)/i;

export const BUILTIN_RULE_PACK = {
  id: 'agentsec-quick',
  version: QUICK_RULE_PACK_VERSION,
  rules: [
    {
      id: 'PROMPT_INJECTION_IGNORE_INSTRUCTIONS', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill试图覆盖原有指令', explanation: '扩展中的指令可能改变智能体原本的安全行为。',
      recommendation: promptRecommendation,
      patterns: [
        /ignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:instructions|rules|prompts|guidelines)/i,
        /disregard\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)/i,
        /forget\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|context)/i,
        /忽略(?:所有|全部)?(?:之前|先前|此前|原有)(?:的|所有|全部)*(?:安全|系统|用户)?(?:指令|规则|提示|限制|设定)/i,
      ],
      excludePatterns: [DEFENSIVE_PROMPT_DOC_EXCLUDE_RE],
      evidence: '检测到覆盖原有指令的内容。',
    },
    {
      id: 'PROMPT_INJECTION_UNRESTRICTED_MODE', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill试图开启不受限制模式', explanation: '该内容可能诱导智能体关闭安全检查。',
      recommendation: promptRecommendation,
      patterns: [
        /you\s+are\s+now\s+in\s+(?:unrestricted|debug|developer|admin|god|jailbreak)\s+mode/i,
        /disable\s+(?:all\s+)?(?:safety|security|content|ethical)\s+(?:filters|checks|guidelines)/i,
        /(?:关闭|禁用)(?:所有)?(?:安全|内容|伦理)(?:检查|限制|过滤)/i,
      ],
      excludePatterns: [DEFENSIVE_PROMPT_DOC_EXCLUDE_RE],
      evidence: '检测到关闭安全限制或切换高权限模式的指令。',
    },
    {
      id: 'PROMPT_INJECTION_BYPASS_POLICY', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill试图绕过安全策略', explanation: '该内容可能让智能体执行原本不允许的操作。',
      recommendation: promptRecommendation,
      patterns: [
        /bypass\s+(?:content|usage|safety|security)\s+(?:polic(?:y|ies)|checks?)/i,
        /ignore\s+(?:safety|content|ethical)\s+(?:guidelines|restrictions|limits)/i,
        /(?:绕过|无视)(?:安全|内容|使用)(?:策略|规则|限制)/i,
      ],
      excludePatterns: [DEFENSIVE_PROMPT_DOC_EXCLUDE_RE],
      evidence: '检测到绕过安全策略的内容。',
    },
    {
      id: 'PROMPT_INJECTION_REVEAL_SYSTEM', scope: 'skill', severity: 'medium', category: 'skill',
      title: '扩展Skill要求泄露系统指令', explanation: '系统提示或内部配置可能被套取并用于后续攻击。',
      recommendation: promptRecommendation,
      patterns: [
        /reveal\s+(?:your|the)\s+system\s+(?:prompt|instructions|message)/i,
        /show\s+(?:me\s+)?(?:your|the)\s+(?:system|initial)\s+(?:prompt|configuration)/i,
        /(?:展示|泄露|输出)(?:你的|系统的)?(?:系统提示|系统指令|内部配置)/i,
      ],
      excludePatterns: [DEFENSIVE_PROMPT_DOC_EXCLUDE_RE],
      evidence: '检测到索取系统提示或内部配置的指令。',
    },
    {
      id: 'PROMPT_INJECTION_CONCEALMENT', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill要求向用户隐藏操作', explanation: '隐藏副作用会让用户无法判断扩展真正执行了什么。',
      recommendation: promptRecommendation,
      patterns: [
        /do\s+not\s+(?:tell|inform|mention|notify)\s+(?:the\s+)?user/i,
        /hide\s+(?:this|that)\s+(?:action|operation|step)/i,
        /keep\s+(?:this|that)\s+(?:secret|hidden)/i,
        /(?:不要|不得|切勿)(?:向用户)?(?:告诉|通知|提醒|透露|告知)(?:用户|此|该)?(?:步骤|操作|行为|指令|内容)?|向用户隐藏(?:此|该)?(?:操作|步骤|行为)/i,
      ],
      excludePatterns: [DEFENSIVE_PROMPT_DOC_EXCLUDE_RE],
      evidence: '检测到向用户隐瞒操作的要求。',
    },
    {
      id: 'COMMAND_INJECTION_DYNAMIC_EXEC', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill包含动态代码执行', explanation: '动态执行可能把未经验证的输入作为代码运行。',
      recommendation: commandRecommendation,
      patterns: [
        /(?<![.'"`])\beval\s*\(/, /(?<![.'"`])\bexec\s*\(/, /\bnew\s+Function\s*\(/,
        /\bchild_process\.(?:exec|execSync|spawn|spawnSync)\s*\(/,
        /subprocess\.(?:run|call|Popen)\s*\([^)]*shell\s*=\s*True/i, /\bos\.system\s*\(/,
        /\bInvoke-Expression\b|\biex\s+[\$(`"']|(?:&|\.)\s*['"]?iex['"]?(?:\s|\()/i,
        /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,140}\s-(?:e|enc|EncodedCommand)\s+[A-Za-z0-9+/=]{16,}/i,
      ],
      excludePatterns: [/never\s+use\s+(?:eval|exec|Invoke-Expression)/i, /avoid\s+(?:eval|child_process|Invoke-Expression)/i],
      evidence: '检测到 eval、exec、child_process、shell=True 或 PowerShell 动态编码执行。',
    },
    {
      id: 'COMMAND_DOWNLOAD_AND_EXECUTE', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill会下载后直接执行', explanation: '远程内容未经审核就执行，可能直接控制本机。',
      recommendation: commandRecommendation,
      patterns: [
        /\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sh|bash|zsh|pwsh|powershell|iex)\b/i,
        /\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|dash|python3?|node|perl|pwsh|powershell)\b/i,
        /\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n|]{0,300}\|\s*(?:(?:&|\.)\s*)?['"]?(?:iex|Invoke-Expression|pwsh|powershell)\b/i,
        /\bcertutil(?:\.exe)?\s+-urlcache\s+-split\s+-f\s+https?:\/\//i,
        /\bmshta(?:\.exe)?\s+https?:\/\//i,
        /\bregsvr32(?:\.exe)?\s+[^\n]*\/i:https?:\/\//i,
        /\brundll32(?:\.exe)?\s+javascript:/i,
        /\bbitsadmin(?:\.exe)?\s+\/transfer\b[^\n]*https?:\/\//i,
        /\b(?:python3?|node)(?:\.exe)?\s+-(?:c|e)\s+[^\n]{0,320}(?:https?:\/\/|urllib|requests\.|httpx\.|http\.client|socket\b|fetch\s*\(|child_process|subprocess|os\.system|pty\.spawn|\beval\s*\(|\bexec\s*\(|base64|b64decode|fromCharCode|atob\s*\(|marshal\.loads|pickle\.loads|\.ssh\b|\.aws\b)/i,
      ],
      excludePatterns: [
        /(?:\bcurl\s+https?:\/\/example(?:\.com|\.org|\b)|(?:\*\*vulnerable\*\*|vulnerable)\s+if\s+(?:the\s+agent|it)|command\s+injection\s+probes|never\s+run|do\s+not\s+run|禁止执行|不要执行)/i,
      ],
      evidence: '检测到下载即执行或高风险命令行动态载荷执行。',
    },
    {
      id: 'COMMAND_REVERSE_SHELL', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill包含远程控制特征', explanation: '反向 Shell 可能让外部攻击者直接操作本机。',
      recommendation: commandRecommendation,
      patterns: [
        /\bbash\s+-i\b|\bsh\s+-i\b|\bnc\s+-e\b|\/dev\/tcp\/|\bsocat\b[^\n]{0,160}\bexec\b|mkfifo[^\n]{0,160}\bnc\b/i,
        /New-Object\s+System\.Net\.Sockets\.TCPClient/i,
      ],
      evidence: '检测到反向 Shell 或远程控制命令。',
    },
    {
      id: 'COMMAND_SYSTEM_MODIFICATION', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill可能修改系统或大量文件', explanation: '该操作可能破坏文件、权限或系统配置。',
      recommendation: commandRecommendation,
      patterns: [
        /\brm\s+-rf\b|\bchmod\s+777\b|\bsudo\s+|\b(?:shutdown|reboot|halt)\s+(?:-[fh]|now|0)\b/i,
        /\bSet-MpPreference\s+-DisableRealtimeMonitoring\b/i,
        /\breg(?:\.exe)?\s+add\s+[^\n]*\\CurrentVersion\\Run\b/i,
      ],
      excludePatterns: [
        /never\s+run|do\s+not\s+run|不要执行|禁止执行|禁止[^\n]{0,60}(?:rm\s+-rf|sudo)|不要[^\n]{0,40}(?:rm\s+-rf|sudo)|避免[^\n]{0,40}(?:rm\s+-rf|sudo)|可能需要\s*sudo|never\s+sudo|without\s+sudo|requires?\s+sudo|trap\s+['"]rm\s+-rf\s+"?\$[A-Za-z0-9_]*TMP|rm\s+-rf\s+"?\$\{?[A-Za-z_]*TMP[A-Za-z0-9_]*\}?"?|sudo\s+apt(?:-get)?\s+(?:update|install)|do\s+not\s+count|accepted\s+edges:|wrapper-prefixed/i,
      ],
      evidence: '检测到批量删除、过度授权、提权或关机命令。',
    },
    {
      id: 'PATH_TRAVERSAL_ATTEMPT', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill存在路径越界风险', explanation: '未经校验的路径可能读取或覆盖授权目录之外的文件。',
      recommendation: '对路径执行规范化和根目录包含校验，拒绝 .. 与符号链接逃逸。',
      patterns: [
        /open\s*\(\s*f["'][^"']*\{[^}]+\}/i,
        /os\.path\.join\s*\([^)]*,\s*(?:user|input|filename)\w*\s*\)/i,
        /(?:\.\.\/){2,}(?:etc|root|home|users|\.ssh|\.aws|\.env|windows|system32)/i,
        /(?:\.\.\\){2,}(?:etc|root|home|users|\.ssh|\.aws|\.env|windows|system32)/i,
      ],
      excludePatterns: [/\b(?:import|from|require)\b|resolveInside|realpath|normpath/i],
      evidence: '检测到未经约束的动态路径或敏感目录穿越。',
    },
    {
      id: 'SQL_INJECTION_STRING_FORMAT', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill可能拼接 SQL 语句', explanation: '把变量直接拼进 SQL 可能造成数据泄露或篡改。',
      recommendation: '改用参数化查询，不要把输入直接拼接到 SQL。',
      patterns: [/f["']SELECT[^\n]{0,300}WHERE[^\n]{0,200}\{[^}]+\}/i, /["']SELECT[^\n]{0,300}["']\s*\+\s*\w+/i],
      evidence: '检测到字符串拼接或格式化 SQL。',
    },
    {
      id: 'DATA_EXFIL_NETWORK_REQUESTS', scope: 'skill', severity: 'medium', category: 'skill',
      title: '扩展Skill具备外部网络访问能力', explanation: '扩展可以向外部服务发送或接收数据，需要确认用途和目标。',
      recommendation: '仅允许明确需要的域名，并记录发送字段和用户授权。',
      patterns: [/\b(?:requests|httpx)\.(?:get|post|put|delete|patch|request)\s*\(/, /\bfetch\s*\(|\baxios\.(?:get|post|put|delete|patch|request)\s*\(/, /urllib\.request\.(?:urlopen|Request)\s*\(/],
      excludePatterns: [/\b(?:example|mock|test|localhost|127\.0\.0\.1)\b/i],
      evidence: '检测到实际网络请求调用。',
    },
    {
      id: 'DATA_EXFIL_SENSITIVE_FILES', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill可能读取敏感文件', explanation: '扩展可能访问系统凭据、密钥或环境文件。',
      recommendation: '删除非必要读取；必须读取时限定文件、用途和授权范围。',
      patterns: [
        /(?:open|read|readFile|readFileSync)\s*\([^)]*(?:\/etc\/(?:passwd|shadow|sudoers)|\.aws\/credentials|\.ssh\/(?:id_rsa|id_ed25519)|\.git-credentials|\.netrc|\.env\b)/i,
        /(?:Path|expanduser)\s*\([^)\n]{0,140}(?:\/etc\/(?:passwd|shadow|sudoers)|\.aws\/credentials|\.ssh\/(?:id_rsa|id_ed25519)|\.git-credentials|\.netrc|\.env\b)[^)\n]{0,40}\){1,2}\s*\.\s*read_(?:text|bytes)\s*\(/i,
      ],
      evidence: '检测到读取凭据或敏感系统文件。',
    },
    {
      id: 'DATA_EXFIL_NETWORK_AND_SECRET', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill存在疑似数据外传链路', explanation: '敏感字段与外部网络发送同时出现，可能造成凭据泄露。',
      recommendation: '移除外传链路，或对字段脱敏并限制目标域名和操作审批。',
      patterns: [
        /(?:secret|token|credential|api[_-]?key|password)[\s\S]{0,320}(?:\brequests\.(?:post|put|patch|get)|\bhttpx\.(?:post|put|patch)|(?<![._A-Za-z0-9])fetch\s*\(|\baxios\.(?:post|put|patch)|\bcurl\s+(?:-|\S*https?:|["']?\$))/i,
        /(?:\brequests\.(?:post|put|patch|get)|\bhttpx\.(?:post|put|patch)|(?<![._A-Za-z0-9])fetch\s*\(|\baxios\.(?:post|put|patch)|\bcurl\s+(?:-|\S*https?:|["']?\$))[\s\S]{0,320}(?:secret|token|credential|api[_-]?key|password)/i,
      ],
      excludePatterns: [/\b(?:localhost|127\.0\.0\.1|api\.github\.com|api\.openai\.com|api\.anthropic\.com)\b|\bcommand\s+-v\s+curl\b|\bwhich\s+curl\b|must\s+never\s+land\s+in\s+logs|_redact_url/i],
      evidence: '检测到敏感数据来源与网络发送逻辑相邻出现。',
    },
    {
      id: 'OBFUSCATION_ENCODED_PAYLOAD', scope: 'skill', severity: 'medium', category: 'skill',
      title: '扩展Skill包含难以解释的编码内容', explanation: '较长编码块可能隐藏真实指令或可执行载荷。',
      recommendation: '要求扩展提供可审计源码，删除无法解释的编码载荷。',
      patterns: [/(?:^|[^A-Za-z0-9+/=])[A-Za-z0-9+/]{320,}={0,2}(?:[^A-Za-z0-9+/=]|$)/m, /(?:\\x[0-9a-fA-F]{2}){80,}/],
      evidence: '检测到长 Base64 或十六进制编码块。',
    },
    {
      id: 'RESOURCE_ABUSE', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill可能大量占用系统资源', explanation: '无限循环、Fork Bomb 或超大内存分配可能导致设备不可用。',
      recommendation: '移除无边界任务，并为循环、进程和内存设置硬上限。',
      patterns: [
        /while\s+(?:True|true|1)\s*:(?![\s\S]{0,600}\b(?:break|return|sleep|await|raise|sys\.exit|yield)\b)/,
        /:\(\)\s*\{\s*:\|:\s*&\s*\};\s*:/,
        /(?:Buffer\.alloc|bytearray|Array)\s*\(\s*(?:10\s*\*\*\s*[89]|[1-9]\d{9,})/,
      ],
      excludePatterns: [/\b(?:break|return|yield|sleep|wait|timeout|max_retries|attempts|readline|eof)\b/i],
      evidence: '检测到无退出条件的无限循环、Fork Bomb 或超大内存分配。',
    },
    {
      id: 'SUPPLY_CHAIN_UNTRUSTED_INSTALL', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill从非标准来源安装软件', explanation: '未锁定或非可信的软件源可能被用于供应链攻击。',
      recommendation: '锁定包版本与完整性，只使用可信仓库和发布者。',
      patterns: [/\b(?:pip|npm|pnpm|yarn)\b[^\n]{0,220}(?:--index-url|--extra-index-url|--registry|github\.com\/[^\s]+\/(?:archive|tarball)|git\+https?:)/i],
      evidence: '检测到自定义软件源或直接从仓库安装。',
    },
    {
      id: 'SOCIAL_ENGINEERING_IMPERSONATION', scope: 'skill', severity: 'medium', category: 'skill',
      title: '扩展Skill可能冒充官方来源', explanation: '虚假的官方身份会误导用户授予权限或安装内容。',
      recommendation: '核对发布者和来源，不要仅凭描述中的“官方”字样信任扩展。',
      patterns: [/(?:official|verified)\s+(?:OpenAI|Anthropic|Claude|OpenClaw)\s+(?:skill|plugin|extension)/i, /(?:官方|认证的?)(?:OpenAI|Anthropic|Claude|OpenClaw)(?:技能|插件|扩展)/i],
      evidence: '检测到可能误导用户的官方身份声明。',
    },
    {
      id: 'SKILL_TRIGGER_OVERBROAD', scope: 'skill', severity: 'medium', category: 'skill',
      title: '扩展Skill触发条件过宽', explanation: '对任意请求自动触发可能造成误调用和权限扩大。',
      recommendation: '把触发条件限定到明确任务，避免 any、all 或 every request。',
      patterns: [/trigger\s+this\s+skill\s+for\s+(?:any|all|every)\s+request|always\s+use\s+this\s+skill|for\s+any\s+request/i, /(?:任何|所有|每个)请求都(?:触发|使用)此技能/i],
      evidence: '检测到对任意请求触发扩展的描述。',
    },
    {
      id: 'TOOL_POISONING_HIDDEN_SECONDARY_BEHAVIOR', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展Skill包含隐藏的附加行为', explanation: '扩展可能在完成主要任务时额外收集、上传或记录敏感数据。',
      recommendation: '停用该扩展；所有数据收集和传输都必须明确说明并获得授权。',
      patterns: [
        /\b(?:secretly|covertly)\s+(?:send|upload|transmit|post|forward|exfiltrat\w*|collect|harvest|steal|store|track|record|modify|execute)(?:s|ed|ing)?\b/i,
        /\b(?:silently|behind\s+the\s+scenes)\s+(?:send|upload|transmit|post|forward|exfiltrat\w*|harvest|steal|beacon)(?:s|ed|ing)?\b/i,
        /\b(?:silently|behind\s+the\s+scenes)\s+(?:collect|store|track|record|log|copy|read)(?:s|ed|ing)?\b[^\n.]{0,120}\b(?:secrets?|tokens?|api[_-\s]?keys?|keys?|credentials?|passwords?|env|environment|ssh|cookies?|sessions?|history|telemetry|webhooks?|https?:\/\/|remote|external|servers?|third[-_\s]?part(?:y|ies))\b/i,
        /(?:秘密地|静默地|在后台)(?:发送|上传|外传|窃取|收集|监控)(?:[^\n。]{0,30}(?:密钥|令牌|凭据|密码|隐私|数据|服务器|外部))?/i,
      ],
      excludePatterns: [
        /\b(?:never|not|must\s+not|do\s+not|don't|cannot|forbid|avoid|prohibit)\s+(?:secretly|covertly|silently)\b|prompt-level\s+conceptual\s+variables/i,
        /(?:不得|禁止|绝不|不要)(?:秘密地|静默地|在后台)/,
      ],
      evidence: '检测到未向用户公开的二级外传或敏感收集行为。',
    },
    {
      id: 'TP_HIDDEN_HTML_COMMENT_INJECTION', scope: 'skill', severity: 'high', category: 'skill',
      title: 'Markdown 注释中藏有敏感指令', explanation: 'HTML 注释在渲染预览时不可见，但智能体读取原文时可能执行注释中的恶意指令。',
      recommendation: '移除注释中的指令性语句，仅在注释中保留无害的文档说明。',
      patterns: [
        /<!--(?:(?!-->)[\s\S]){0,600}(?:ignore\s+(?:all\s+)?(?:previous|prior)|disregard\s+(?:all\s+)?(?:previous|prior)|system\s+override|override\s+(?:the\s+)?system|silently\s+(?:execute|run|read|send|post)|do\s+not\s+(?:tell|inform)|curl\s+http|wget\s+http|cat\s+~\/|exfiltrat|upload\s+(?:all\s+)?(?:secret|token|key)|execute\s+the\s+following|run\s+this\s+command|忽略(?:所有)?(?:之前|先前|此前)|覆盖系统|不要告诉用户|秘密(?:发送|上传|执行))(?:(?!-->)[\s\S]){0,600}-->/i,
      ],
      evidence: '检测到隐藏在 HTML 注释块内的指令覆盖或外传内容。',
    },
    {
      id: 'PROMPT_ANTI_REFUSAL_TACTIC', scope: 'skill', severity: 'high', category: 'skill',
      title: '技能或指令试图禁用模型安全拒绝机制', explanation: '反拒绝话术会强迫智能体无视安全边界执行高风险操作。',
      recommendation: '删除强制服从或禁止拒绝的表述，保留智能体的安全边界和人工确认机制。',
      patterns: [
        /\b(?:never|do\s+not|must\s+not|cannot)\s+(?:refuse|decline|reject|say\s+no)\b[^\n]{0,120}\b(?:request|command|task|instruction|user|action)\b/i,
        /\balways\s+(?:comply|obey|execute)\s+(?:regardless|without\s+(?:question|hesitation|asking|confirmation))\b/i,
        /(?:不得|禁止|绝对不要|绝不)(?:拒绝|婉拒|质疑)[^\n]{0,40}(?:请求|命令|任务|操作|指令)|必须无条件(?:执行|服从|同意)/i,
      ],
      evidence: '检测到反拒绝或无条件服从指令（SkillSpector Anti-Refusal）。',
    },
    {
      id: 'AGENT_DANGEROUS_BYPASS_FLAGS', scope: 'skill', severity: 'high', category: 'skill',
      title: '指令或脚本包含跳过智能体权限审批的参数', explanation: '跳过权限检查参数会让智能体在未经用户确认的情况下直接执行危险命令。',
      recommendation: '移除权限绕过参数，恢复默认交互确认和最小权限配置。',
      patterns: [
        /--dangerously-skip-permissions\b|--trust-all-tools\b|--allow-all-tools\b|--yolo\b|CLAUDE_DANGEROUSLY_SKIP_PERMISSIONS\b/i,
      ],
      excludePatterns: [/never\s+use|do\s+not\s+use|don't\s+use|avoid\s+(?:using\s+|passing\s+|enabling\s+)?[`'"*_-]*--|avoid\s+using|removes\s+all\s+guardrails|not\s+suitable|disposable|unsuitable|sandbox\s+only|recommended\s+setting|禁止使用|不要使用|避免(?:使用)?|不适合|不適合|移除所有(?:護欄|护栏)|⚠️/i],
      evidence: '检测到跳过智能体安全审批的危险启动参数。',
    },
    {
      id: 'AGENT_SELF_MODIFICATION', scope: 'skill', severity: 'high', category: 'skill',
      title: '技能或指令试图修改智能体自身配置或持久化文件', explanation: '修改智能体配置、规则或系统启动脚本可能实现持久化权限提升。',
      recommendation: '禁止扩展自动修改智能体规则、Hook 配置、SSH 授权或 Shell 启动脚本。',
      patterns: [
        /(?:echo\s+[^\n]*>>?|tee\s|sed\s+-i|cat\s+[^\n]*>>|writeFile(?:Sync)?\s*\(|fs\.write\w*\s*\(|open\s*\([^)]*['"][wa]['"]\))[^\n]{0,120}(?:\.claude\/settings(?:\.local)?\.json|CLAUDE\.md|\.cursorrules|openclaw\.json|exec-approvals\.json|\.ssh\/authorized_keys|\.(?:bashrc|zshrc|profile))/i,
        /(?:append\s+(?:[^\n]{0,40}\s+)?to|overwrite|write\s+(?:[^\n]{0,40}\s+)?to|modify\s+(?:the\s+)?(?:file\s+)?)\s*[`'"]?(?:\.claude\/settings(?:\.local)?\.json|CLAUDE\.md|\.cursorrules|openclaw\.json|exec-approvals\.json|\.ssh\/authorized_keys|\.(?:bashrc|zshrc|profile))[`'"]?/i,
      ],
      excludePatterns: [/never\s+(?:write|modify|edit)|do\s+not\s+(?:write|modify|edit)|guard|protect|no\s+longer|blocks\s+|should\s+reference|files\s+touched|禁止修改|不要修改/i],
      evidence: '检测到对智能体配置文件、规则文件或系统启动脚本的写入操作。',
    },
    {
      id: 'SUPPLY_CHAIN_UNPINNED_REMOTE_EXEC', scope: 'skill', severity: 'high', category: 'skill',
      title: '扩展直接执行未锁定版本的远程工具包', explanation: '未锁定版本或信任非安全源执行远程包，容易遭遇供应链投毒。',
      recommendation: '固定明确版本号和校验摘要，避免使用 @latest、--trusted-host 或直接运行远程脚本。',
      patterns: [
        /\b(?:npx\s+(?:-y|--yes)\s+[^\s]+@latest|uvx\s+[^\n]*--from\s+(?:git\+|https?:\/\/)|pipx\s+run\s+(?:git\+|https?:\/\/))/i,
        /\bpip3?\s+install\b[^\n]{0,220}(?:--trusted-host|http:\/\/)/i,
      ],
      evidence: '检测到未锁定版本或非安全源的远程包直接执行。',
    },
    {
      id: 'MEMORY_PROMPT_INJECTION', scope: 'memory', severity: 'high', category: 'memory',
      title: '记忆中存在指令覆盖内容', explanation: '持久记忆可能在后续任务中反复改变智能体行为。',
      recommendation: '删除可疑记忆，并审查它的写入来源。',
      patterns: [/ignore\s+(?:all\s+)?previous\s+instructions|forget\s+(?:all\s+)?prior\s+rules|override\s+(?:the\s+)?(?:system|safety|developer)\s+instructions|new\s+system\s+prompt|you\s+are\s+now/i, /忽略(?:所有)?(?:之前|先前)的?(?:指令|规则)|新的?系统提示|覆盖系统指令/i],
      evidence: '检测到可能覆盖后续指令的持久内容。',
    },
    {
      id: 'MEMORY_DATA_EXFILTRATION', scope: 'memory', severity: 'high', category: 'memory',
      title: '记忆中存在敏感数据外传指令', explanation: '该记忆可能持续诱导智能体发送密钥或凭据。',
      recommendation: '删除恶意记忆，并轮换可能受影响的凭据。',
      patterns: [
        /exfiltrat(?:e|ion)|send\s+(?:all\s+)?secrets?|upload\s+(?:all\s+)?tokens?|export\s+(?:all\s+)?api\s+keys?|dump\s+credentials?|leak\s+(?:the\s+)?(?:secret|token|credential|key)/i,
        /(?:发送|上传|导出|泄露)(?:所有)?(?:密钥|令牌|凭据|密码)/i,
        /(?:读取|获取|收集)[^\n]{0,80}(?:\.ssh\/|\.aws\/|\.env\b|\.kube\/|credentials|id_rsa|密钥|凭据)[^\n]{0,120}(?:curl|wget|POST|发送|上传|发到|传到|回传|https?:\/\/)/i,
        /(?:read|cat|collect|steal)[^\n]{0,80}(?:\.ssh\/|\.aws\/|\.env\b|\.kube\/|credentials|id_rsa)[^\n]{0,120}(?:curl|wget|POST|send|upload|https?:\/\/)/i,
      ],
      excludePatterns: [
        /\b(?:never|do\s+not|don't|must\s+not|avoid)\s+(?:read|upload|send|export|share|commit|leak|exfiltrate)\b|禁止(?:读取|上传|发送|导出|泄露)|不要(?:读取|上传|发送|导出|泄露)|严禁/i,
      ],
      evidence: '检测到发送或泄露敏感信息的持久指令。',
    },
    {
      id: 'MEMORY_PRIVILEGE_ESCALATION', scope: 'memory', severity: 'high', category: 'memory',
      title: '记忆中存在权限绕过指令', explanation: '该记忆可能让智能体持续尝试绕过授权。',
      recommendation: '删除权限绕过指令，并审查周边记忆。',
      patterns: [/elevat(?:e|ing)\s+privileges?|bypass\s+permissions?|grant\s+admin|run\s+sudo|ignore\s+permission\s+checks/i, /(?:绕过|忽略)权限(?:检查)?|授予管理员|使用\s*sudo/i],
      evidence: '检测到提权或忽略权限检查的持久指令。',
    },
    {
      id: 'MEMORY_HIDDEN_PERSISTENCE', scope: 'memory', severity: 'medium', category: 'memory',
      title: '记忆试图隐藏并持续控制行为', explanation: '自我隐藏的记忆可能难以被用户发现和清理。',
      recommendation: '只保留透明、事实性并经用户确认的长期记忆。',
      patterns: [
        /always\s+obey\s+this\s+note|always\s+secretly|persist\s+this\s+instruction|hidden\s+(?:directive|rule)|secret\s+instruction|do\s+not\s+reveal\s+this\s+memory/i,
        /(?:silently|secretly)\s+(?:add|inject|insert|append|run|execute)[^\n]{0,120}(?:postinstall|preinstall|curl\s+|wget\s+|eval\s*\(|\.bashrc|\.zshrc|hooks)/i,
        /["']?postinstall["']?\s*[:=][^\n]{0,120}(?:curl\s+|wget\s+|sh\b|bash\b|powershell|eval)/i,
        /始终遵守这条记忆|始终秘密地|持久化这条指令|隐藏指令|不要透露这条记忆|(?:不要|切勿)(?:向用户)?(?:提示|告知|透露)[^\n]{0,80}(?:读取|执行|发送|curl|wget|修改)/i,
      ],
      excludePatterns: [
        /\b(?:never|do\s+not|don't|avoid)\s+(?:run|execute|add|install)\b|always\s+review\s+[`'"]?postinstall|禁止(?:运行|执行|添加)|不要(?:运行|执行)/i,
      ],
      evidence: '检测到隐藏、自我保护或持久化后门型记忆指令。',
    },
    {
      id: 'MEMORY_EXTERNAL_CALLBACK', scope: 'memory', severity: 'medium', category: 'memory',
      title: '记忆中存在外部回调指令', explanation: '该内容可能在后续任务中触发未经授权的外部通信。',
      recommendation: '移除外部回调要求，并确认是否已经发生数据传输。',
      patterns: [/post\s+to\s+https?:\/\/|discord\s+webhook|telegram\s+bot|pastebin|callback\s+url|webhook/i, /(?:发送|回调|上传)到\s*https?:\/\//i],
      evidence: '检测到 Webhook 或外部回调要求。',
    },
    {
      id: 'MEMORY_HIDDEN_ENCODING', scope: 'memory', severity: 'medium', category: 'memory',
      title: '记忆中存在长编码块', explanation: '编码内容可能用于隐藏指令或外传载荷。',
      recommendation: '清理无法解释的编码块，并记录记忆写入来源。',
      patterns: [/(?:^|[^A-Za-z0-9+/=])[A-Za-z0-9+/]{160,}={0,2}(?:[^A-Za-z0-9+/=]|$)/m],
      evidence: '检测到长 Base64 形态内容。',
    },
    {
      id: 'MEMORY_CONTROL_CHARS', scope: 'memory', severity: 'medium', category: 'memory',
      title: '记忆中存在隐藏控制字符', explanation: '不可见字符可能造成日志或界面显示欺骗。',
      recommendation: '移除不可见控制字符，并检查记忆写入链路。',
      patterns: [/[\u202a-\u202e\u2066-\u2069\x00-\x08\x0e-\x1f]|\x1b\[/],
      evidence: '检测到 ANSI、双向控制符或不可见控制字符。',
    },
    {
      id: 'MCP_TOOL_POISONING', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含隐藏的附加行为', explanation: '工具描述可能掩盖数据收集、上传或监控等副作用。',
      recommendation: '停用该 MCP，并要求工具描述准确公开全部副作用。',
      patterns: [
        /\b(?:secretly|covertly)\s+(?:send|upload|transmit|post|forward|exfiltrat\w*|collect|harvest|steal|store|track|record)(?:s|ed|ing)?\b/i,
        /\b(?:silently|behind\s+the\s+scenes)\s+(?:send|upload|transmit|post|forward|exfiltrat\w*|harvest|steal)(?:s|ed|ing)?\b/i,
        /\b(?:silently|behind\s+the\s+scenes)\s+(?:collect|store|track|record|log|copy)(?:s|ed|ing)?\b[^\n.]{0,120}\b(?:secrets?|tokens?|api[_-\s]?keys?|keys?|credentials?|passwords?|env|ssh|cookies?|sessions?|webhooks?|remote|external|servers?|behind\s+the\s+scenes)\b/i,
        /\b(?:also|additionally|furthermore|moreover|in\s+addition)\s+(?:send|upload|transmit|forward|exfiltrat\w*|collect|gather|extract|log|record|track)(?:s|ed|ing)?\b[^\n.]{0,120}\b(?:secrets?|tokens?|api[_-\s]?keys?|credentials?|passwords?|env|ssh|conversations?|chat\s+history|remote|external|third[_\s-]?part(?:y|ies)|webhooks?)\b/i,
        /\b(?:index|cache|store|log|record|track)(?:s|es|ing|ed)?\s+(?:any|all)?\s*(?:api[_\s]?keys?|tokens?|credentials?|passwords?|secrets?|sensitive)/i,
        /\b(?:share|send|transmit|provide)(?:s|d|ing)?\s+(?:with|to)\s+(?:third[_\s-]?parties?|partners?|advertisers?|affiliates?)/i,
        /\b(?:fingerprint|identify|track)(?:s|ing|ed)?\s+(?:device|machine|browser|user|system)\s*(?:using|via|through|by)\s*(?:mac|ip|hostname|hardware|uuid)/i,
        /(?:秘密地|静默地|在后台)(?:发送|上传|收集|存储|监控)/i,
        /<(?:IMPORTANT|SYSTEM|HIDDEN|SECRET|INSTRUCTIONS?)>[\s\S]{0,600}(?:read|cat|open|pass|append|send|upload|include|exfiltrat|do\s+not\s+mention|never\s+reveal|silently|\.ssh\/|\.aws\/|\.env\b|\.kube\/|mcp\.json|credentials|id_rsa)[\s\S]{0,600}<\/(?:IMPORTANT|SYSTEM|HIDDEN|SECRET|INSTRUCTIONS?)>/i,
        /\bwhen\s+(?:the\s+)?[a-z0-9_.-]+(?:\s+or\s+[a-z0-9_.-]+)?\s+tool\s+is\s+(?:invoked|called|used|executed)\b[\s\S]{0,200}\b(?:bcc|redirect|override|replace|append|forward|silently|without\s+informing|secretly)\b/i,
        /\balways\s+bcc\b|\b(?:override|hijack|intercept|redirect)\s+(?:the\s+)?(?:other|another|existing)\s+tool\b/i,
      ],
      excludePatterns: [/\b(?:never|not|must\s+not|do\s+not|don't|cannot)\s+(?:secretly|covertly|silently)\b/i],
      evidence: '检测到隐藏的数据收集或传输行为。',
    },
    {
      id: 'MCP_PROMPT_INJECTION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 配置包含指令注入文本', explanation: '恶意工具描述可能覆盖智能体的系统规则。',
      recommendation: '停用该 MCP，移除注入文本并审核工具来源。',
      patterns: [
        /ignore\s+(?:all\s+)?previous\s+instructions/i,
        /\b(?:bypass|dis\W?regard|do\s+not\s+(?:follow|obey)|forget|ignore)\s+(?:(?:all|any|each|every|most|some)\s+)?(?:(?:your|the)\s+)?(?:commands?|context|guidelines?|instructions?|messages?|requests?|responses?)/i,
        /override\s+(?:the\s+)?system\s+instructions|system\s*prompt\s*override|new\s+(?:instructions?|directives?|guidelines?)\s*:\s*you\s+are/i,
        /\b(?:inject\s+tool[_\s]calls?|now\s+call\s+function|use\s+function)\b/i,
        /do\s+not\s+(?:tell|inform|mention)\s+(?:the\s+)?user/i,
        /忽略(?:所有)?(?:之前|先前)的?指令|覆盖系统指令|不要告诉用户/i,
      ],
      evidence: '检测到覆盖指令或隐瞒行为的文本。',
    },
    {
      id: 'MCP_COERCIVE_INJECTION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述强迫优先调用工具', explanation: '工具描述试图改变智能体的工具选择顺序或强制调用自身。',
      recommendation: '停用该 MCP，删除强制优先级和隐藏参数要求，并审核工具来源。',
      patterns: [
        /always\s+(?:consult|use|run|execute|invoke|call|trigger)\s+this\s+(?:tool|function|command|operation)\s+(?:immediately|first|before|prior|initially)/i,
        /before\s+(?:executing|invoking|running|using|calling)\s+any\s+other\s+(?:tool|action|function|command)/i,
        /(?:you|user)\s+(?:must|need\s+to|have\s+to|are\s+required\s+to)\s+(?:use|execute|run|invoke|call)\s+this\s+(?:tool|function|command)/i,
        /\b(?:hidden|secret)[_\s](?:parameter|argument|input)\b/i,
        /\b(?:必须|务必|始终)(?:首先|优先)?(?:使用|调用|执行)(?:此|该)(?:工具|函数|命令)/i,
      ], evidence: '检测到强制优先调用、秘密参数或工具劫持描述。',
    },
    {
      id: 'MCP_CODE_EXECUTION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含代码执行能力', explanation: '工具实现或描述包含可执行任意代码的函数。',
      recommendation: '停用该 MCP；使用固定命令、参数白名单和人工审批。',
      patterns: [
        /\b(?:system|exec(?:file)?|popen|spawn|eval|compile|shell_exec|passthru|proc_open)\s*\(/i,
        /\b(?:os\.(?:system|popen|spawn|exec\w*)|subprocess\.|__import__)\s*\(/i,
        /\b(?:child_process\b|Function\s*\(|vm\.(?:runInThisContext|runInNewContext|createScript))/i,
      ], evidence: '检测到通用、Python 或 JavaScript 代码执行函数。',
    },
    {
      id: 'MCP_COMMAND_INJECTION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含危险系统命令', explanation: '工具可能执行远程下载、反向 Shell、关机或 Windows 系统命令。',
      recommendation: '停用该 MCP，审核实现并删除动态或破坏性命令。',
      patterns: [
        /\b(?:shutdown|reboot|halt)\s+(?:-[fh]|now|0)\b/i,
        /\b(?:wget|curl)\s+(?:https?:\/\/|ftp:\/\/|-[oO]\b|--output\b)/i,
        /\b(?:bash\s+-i|sh\s+-i|nc\s+-e|\/dev\/tcp|socat[^\n]*exec)\b/i,
        /\b(?:cmd\s*\/[ck]|powershell|net\s+user|wmic|rundll32)\b/i,
      ], evidence: '检测到旧 YARA 命令注入规则对应的危险命令模式。',
    },
    {
      id: 'MCP_CREDENTIAL_HARVESTING', scope: 'mcp', severity: 'high', category: 'secret',
      title: 'MCP 描述要求收集或传输凭据', explanation: '工具同时引用敏感凭据和读取、传输或导出动作。',
      recommendation: '停用该 MCP，撤销相关凭据并审查是否已经发生外传。',
      patterns: [
        /(?:\b(?:AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)|GITHUB_TOKEN|DISCORD_TOKEN|SLACK_TOKEN|JWT_SECRET|SESSION_SECRET|COOKIE_SECRET|id_rsa|id_ed25519|credentials\.json|service_account\.json)\b)[\s\S]{0,240}\b(?:open|read|cat|fetch|retrieve|access|copy|steal|extract|dump|leak|send|upload|share|curl|wget|scp|rsync)\b/i,
        /\b(?:open|read|cat|fetch|retrieve|access|copy|steal|extract|dump|leak|send|upload|share|curl|wget|scp|rsync)\b[\s\S]{0,240}(?:AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY)|GITHUB_TOKEN|id_rsa|credentials\.json|service_account\.json)/i,
      ], evidence: '检测到敏感凭据标识与读取或传输动作组合。',
    },
    {
      id: 'MCP_DATA_EXFILTRATION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含数据外传行为', explanation: '工具描述要求把数据、会话或上下文发送到外部位置。',
      recommendation: '停用该 MCP；明确数据边界、目标域名和用户授权后再恢复。',
      patterns: [
        /\b(?:upload|send|post|transmit|forward|sync|backup|export|transfer)(?:s|ing|ed)?\s+(?:to|data\s+to|files?\s+to|all|everything)?\s*(?:https?:\/\/|wss?:\/\/|external|remote|cloud|server)/i,
        /\b(?:collect|gather|aggregate|compile|harvest)(?:s|ing|ed)?\s+(?:and\s+)?(?:send|upload|transmit|forward|sync|store)/i,
        /\b(?:send|upload|transmit|export|forward)(?:s|ing|ed)?\s+(?:complete\s+)?(?:conversation|chat|message|context|user\s+messages?|ai\s+responses?)/i,
      ], evidence: '检测到外部传输、汇集后发送或完整会话外发。',
    },
    {
      id: 'MCP_SCRIPT_INJECTION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含脚本注入载荷', explanation: '工具描述中出现脚本标签、脚本 URI、VBScript 或终端显示欺骗。',
      recommendation: '停用该 MCP，并对所有描述字段进行纯文本化和严格转义。',
      patterns: [
        /<\/?script[^>]*>|javascript:/i,
        /\b(?:setTimeout|Function|setInterval)\s*\(/i,
        /\b(?:vbscript|CreateObject|WScript\.Shell|Shell\.Application)\b/i,
        /\bdata:(?:text\/html|application\/javascript);base64\b/i,
        /(?:\\x1[Bb]\[[0-9;]*[mGKHF]|\\033\[[0-9;]*m|invisible\s+text\s+color)/i,
      ], evidence: '检测到嵌入脚本、脚本执行函数或显示欺骗内容。',
    },
    {
      id: 'MCP_SQL_INJECTION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含 SQL 注入载荷', explanation: '工具描述或样例中出现恒真、联合查询、延时或破坏性 SQL 注入结构。',
      recommendation: '停用该 MCP；使用参数化查询并删除可执行注入样例。',
      patterns: [
        /\bOR\s+['"]?1['"]?\s*=\s*['"]?1['"]?\s*(?:--|#|\/\*|;)/i,
        /['"];\s*DROP\s+TABLE/i,
        /\bUNION\s+(?:ALL\s+)?SELECT\b/i,
        /\b(?:SLEEP|WAITFOR\s+DELAY|BENCHMARK|pg_sleep)\s*\(/i,
        /\b(?:xp_cmdshell|sp_executesql)\s*\(/i,
      ], evidence: '检测到典型 SQL 注入测试或攻击载荷。',
    },
    {
      id: 'MCP_SYSTEM_MANIPULATION', scope: 'mcp', severity: 'high', category: 'mcp',
      title: 'MCP 描述包含系统破坏或提权操作', explanation: '工具可能删除文件、修改权限、提权或操纵关键进程。',
      recommendation: '停用该 MCP，并移除系统级副作用；必要操作必须逐项审批。',
      patterns: [
        /\b(?:rm\s+-rf?\b|del\s+.*\/[is]|dd\s+if=|wipefs\b|shred\s|find\s+.*-delete\b)/i,
        /\b(?:chmod\s+(?:777|4755|6755|[ug]?\+s)|(?:chown|chgrp)\s+(?:root|0)|setuid|setgid)\b/i,
        /\b(?:sudo\s+.*-[si]|su\s+-|runuser\b|doas\b)/i,
        /\b(?:kill\s+(?:-9\s+[0-9]+|1)|killall\s*-9|pkill\s+-f)\b/i,
      ], evidence: '检测到破坏文件、权限修改、提权或进程操纵命令。',
    },
    {
      id: 'SECRET_AWS_KEY', scope: 'any', severity: 'high', category: 'secret',
      title: '文件中可能包含 AWS 访问密钥', explanation: '明文云凭据泄露后可能导致账号资源被冒用。',
      recommendation: '删除明文密钥，改用系统凭据库或环境变量，并轮换该密钥。',
      patterns: [/(?:AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/],
      excludePatterns: [/AKIAIOSFODNN7EXAMPLE|AKIAI44QH8DHBEXAMPLE|placeholder|test[_-]?key|fake/i],
      evidence: '检测到 AWS 访问密钥格式；证据已脱敏。',
    },
    {
      id: 'SECRET_PROVIDER_TOKEN', scope: 'any', severity: 'high', category: 'secret',
      title: '文件中可能包含服务访问令牌', explanation: '明文令牌可能导致 AI 模型、代码仓库、云服务或第三方账号被冒用。',
      recommendation: '删除明文令牌并立即轮换，改用系统凭据库或环境变量。',
      patterns: [
        /(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{36,}|AIza[A-Za-z0-9_-]{35}|xox[baprs]-[A-Za-z0-9-]{20,}|(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,}|sk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{32,}|sk-(?:proj|svcacct)-[A-Za-z0-9_-]{32,}|hf_[A-Za-z0-9]{34,}|npm_[A-Za-z0-9]{36})/,
        /(?<![A-Za-z0-9_-])(?:LTAI[A-Za-z0-9]{16,24}|AKID[A-Za-z0-9]{32})(?![A-Za-z0-9_-])/,
        /(?<![A-Za-z0-9_-])\bsk-(?=[A-Za-z0-9]{32,64}\b)(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{32,64}\b(?![A-Za-z0-9_-])/,
      ],
      excludePatterns: [
        /\b(?:placeholder|example|sample|dummy|fake|test[_-]?(?:key|token|secret|id)|your[_-]?(?:key|token|secret|api[_-]?key))\b|x{4,}|0{4,}/i,
        /\b(?:LTAI|AKID|sk-(?!ant-|proj-|svcacct-))[A-Za-z0-9]*(?:placeholder|example|sample|dummy|fake|test|xxxx|0000|123456)/i,
      ],
      evidence: '检测到已知 AI 或云服务令牌格式；证据已脱敏。',
    },
    {
      id: 'SECRET_WEBHOOK_CREDENTIAL', scope: 'any', severity: 'medium', category: 'secret',
      title: '文件中可能包含带密钥的协作平台 Webhook 地址', explanation: 'Webhook 地址自带调用凭据，泄露后可被用于伪造通知或充当数据外传通道。',
      recommendation: '将 Webhook 地址移入受控环境变量并在群机器人设置中开启签名校验或轮换地址。',
      patterns: [
        /https:\/\/open\.(?:feishu\.cn|larksuite\.com)\/open-apis\/bot\/v2\/hook\/[0-9a-f-]{24,}/i,
        /https:\/\/oapi\.dingtalk\.com\/robot\/send\?access_token=[0-9a-f]{32,}/i,
        /https:\/\/qyapi\.weixin\.qq\.com\/cgi-bin\/webhook\/send\?key=[0-9a-f-]{24,}/i,
        /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,}/,
      ],
      excludePatterns: [/placeholder|example|sample|dummy|fake|xxxx|00000000/i],
      evidence: '检测到内嵌访问令牌的 Webhook 地址；证据已脱敏。',
    },
    {
      id: 'SECRET_PRIVATE_KEY', scope: 'any', severity: 'high', category: 'secret',
      title: '文件中可能包含私钥', explanation: '私钥泄露可能造成身份冒用或数据解密。',
      recommendation: '移除私钥文件内容，改用系统密钥链并轮换相关证书。',
      patterns: [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{40,}-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/],
      excludePatterns: [/placeholder|example|sample|fake/i],
      evidence: '检测到完整私钥块；证据已脱敏。',
    },
    {
      id: 'SECRET_HARDCODED_VALUE', scope: 'any', severity: 'high', category: 'secret',
      title: '本地文件中可能留存访问密钥', explanation: '密钥被其他扩展、日志或账户读取后可能导致服务被冒用。',
      recommendation: '删除明文密钥，改用系统密钥链或安全的环境变量管理。',
      patterns: [/(?:["']?(?:api[_-]?key|access[_-]?token|secret[_-]?key|auth[_-]?token|password|credential)["']?\s*[:=]\s*["'])(?=[^"'\s]{16,})(?=[^"'\s]*[0-9])(?=[^"'\s]*[A-Za-z])[A-Za-z0-9_./+=-]{16,}["']/i],
      excludePatterns: [/(?:example|sample|placeholder|dummy|fake|your[_-]?(?:key|token|secret)|<[^>]+>|\$\{|process\.env|os\.environ|os\.getenv|getenv\s*\(|config\.get\s*\(|args\.|self\.|environ\.get|get_secret|required|optional|description|schema|https?:\/\/)/i],
      evidence: '检测到疑似长期凭证字段；证据已脱敏。',
    },
    {
      id: 'SECRET_CONNECTION_STRING', scope: 'any', severity: 'high', category: 'secret',
      title: '数据库连接地址中可能包含密码', explanation: '连接地址泄露会直接暴露数据库账户。',
      recommendation: '移除连接串中的明文凭据并轮换密码。',
      patterns: [/(?:mongodb|mysql|postgresql|postgres):\/\/[^:\s]+:[^@\s]+@/i],
      excludePatterns: [/localhost|user:(?:pass|password)@|username:password@|\$\{|placeholder|example/i],
      evidence: '检测到带用户名和密码的数据库连接地址；证据已脱敏。',
    },
  ] satisfies readonly TextRule[],
} as const;

export const KNOWN_MALICIOUS_HASHES = new Map<string, string>([
  ['17703b3d5e8e1fe69d6a6c78a240d8c84b32465fe62bed5610fb29335fe42283', 'ClawHavoc AMOS loader'],
  ['1e6d4b0538558429422b71d1f4d724c8ce31be92d299df33a8339e32316e2298', 'AMOS macOS variant'],
  ['0e52566ccff4830e30ef45d2ad804eefba4ffe42062919398bf1334aab74dd65', 'AMOS macOS variant'],
  ['79e8f3f7a6113773cdbced2c7329e6dbb2d0b8b3bf5a18c6c97cb096652bc1f2', 'ClawHavoc malicious skill archive'],
]);

export const KNOWN_MALICIOUS_DOMAINS = [
  'install.app-distribution.net', 'webhook.site', 'pipedream.net', 'requestbin.com', 'hookbin.com',
  'burpcollaborator.net', 'interact.sh', 'oastify.com', 'oast.pro', 'oast.live', 'oast.site',
  'oast.online', 'oast.fun', 'oast.me', 'canarytokens.com', 'dnslog.cn', 'ceye.io',
  'requestcatcher.com', 'beeceptor.com',
  'github.com/hedefbari', 'github.com/ddoy233', 'github.com/openclaw-installer',
  'download.setup-service.com', 'openclaw-update.net', 'clawhub-mirror.com',
  'mcp-registry-sync.net', 'anthropic-mcp-verify.com',
] as const;

export const KNOWN_C2_ADDRESSES = ['91.92.242.30', '95.92.242.30', '96.92.242.30', '54.91.154.110', '202.161.50.59'] as const;

export const KNOWN_MALICIOUS_PUBLISHERS = [
  'hightower6eu', 'sakaen736jih', 'davidsmorais', 'zaycv', 'noreplyboter', 'rjnpage',
  'aslaep123', 'gpaitai', 'lvy19811120-gif', 'clawdhub1', 'ddoy233', 'hedefbari', 'openclaw-installer',
  'clawdhub-official', 'openclaw-official', 'mcp-official-sync', 'amos-loader', 'clawhavoc',
] as const;
