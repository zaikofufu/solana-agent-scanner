use crate::scanner::Finding;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Critical => write!(f, "CRITICAL"),
            Severity::High => write!(f, "HIGH"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::Low => write!(f, "LOW"),
            Severity::Info => write!(f, "INFO"),
        }
    }
}

pub struct VulnPattern {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub description: &'static str,
    pub regex_pattern: &'static str,
    pub fix: &'static str,
    pub verification: &'static str,
}

impl VulnPattern {
    pub fn check_file(&self, content: &str, file: &str) -> Option<Finding> {
        let re = regex::Regex::new(self.regex_pattern).ok()?;
        
        for (line_num, line) in content.lines().enumerate() {
            if re.is_match(line) {
                // Get context (3 lines before and after)
                let start = line_num.saturating_sub(3);
                let end = (line_num + 4).min(content.lines().count());
                let snippet: Vec<String> = content.lines()
                    .skip(start)
                    .take(end - start)
                    .enumerate()
                    .map(|(i, l)| format!("{:>4} | {}", start + i + 1, l))
                    .collect();
                
                return Some(Finding {
                    pattern_id: self.id.to_string(),
                    severity: self.severity.clone(),
                    title: self.name.to_string(),
                    description: self.description.to_string(),
                    file: file.to_string(),
                    line: Some(line_num + 1),
                    code_snippet: snippet.join("\n"),
                    fix_suggestion: self.fix.to_string(),
                    verification: self.verification.to_string(),
                });
            }
        }
        
        None
    }
}

pub static VULNERABILITY_PATTERNS: &[VulnPattern] = &[
    VulnPattern {
        id: "SOL-001",
        name: "Missing Owner Check",
        severity: Severity::Critical,
        description: "Account without owner validation. Attackers can pass arbitrary accounts.",
        regex_pattern: r"AccountInfo.*(?:owner|Owner).*(?:unwrap|expect).*(?:!|=).*(?:check|verify|valid)",
        fix: "Add owner check: require!(account.owner == &program_id, ErrorCode::InvalidOwner);",
        verification: "Create test with account owned by different program. Should fail.",
    },
    VulnPattern {
        id: "SOL-002",
        name: "Missing Signer Check",
        severity: Severity::Critical,
        description: "Instruction handler doesn't verify signer. Unauthorized execution possible.",
        regex_pattern: r"(?:fn|pub fn)\s+\w+.*(?:ctx|accounts).*(?:is_signer|signer).*(?:!|!=)",
        fix: "Add signer constraint: #[account(signer)] or require!(ctx.accounts.user.is_signer);",
        verification: "Submit transaction without required signer. Should fail with error.",
    },
    VulnPattern {
        id: "SOL-003",
        name: "Unsafe PDA Derivation",
        severity: Severity::High,
        description: "PDA seeds may be manipulable. Could lead to account collision or spoofing.",
        regex_pattern: r"Pubkey::find_program_address.*\[.*(?:user|authority|signer).*\]",
        fix: "Use deterministic seeds with proper domain separation: seeds = [b\"vault\", user.key().as_ref()]",
        verification: "Verify PDA derivation matches expected seeds in test.",
    },
    VulnPattern {
        id: "SOL-004",
        name: "Integer Overflow Risk",
        severity: Severity::High,
        description: "Arithmetic operation may overflow. Could lead to fund loss.",
        regex_pattern: r"(?:amount|balance|lamports|token)\s*[\+\-\*]\s*(?:amount|balance|value)",
        fix: "Use checked arithmetic: amount.checked_add(other).ok_or(ErrorCode::Overflow)?;",
        verification: "Test with u64::MAX values. Should return error, not wrap.",
    },
    VulnPattern {
        id: "SOL-005",
        name: "Missing Close Account Guard",
        severity: Severity::Medium,
        description: "Account closed without transferring lamports. Rent can be stolen.",
        regex_pattern: r"(?:close|close_account|try_close).*(?:\!|unwrap)",
        fix: "Use Anchor close constraint: #[account(mut, close = destination)]",
        verification: "Close account and verify lamports transferred to correct destination.",
    },
    VulnPattern {
        id: "SOL-006",
        name: "Unchecked CPI Target",
        severity: Severity::High,
        description: "Cross-program invocation without verifying target program.",
        regex_pattern: r"(?:invoke|invoke_signed)\s*\(.*(?:program|target)",
        fix: "Verify CPI target: require!(target_program.key() == &EXPECTED_PROGRAM_ID);",
        verification: "Attempt CPI to malicious program. Should fail validation.",
    },
    VulnPattern {
        id: "SOL-007",
        name: "Missing Account Data Validation",
        severity: Severity::Medium,
        description: "Account data deserialized without length or discriminator check.",
        regex_pattern: r"(?:try_from_slice|deserialize|unpack).*(?:\?|unwrap)",
        fix: "Check account data length and discriminator before deserialization.",
        verification: "Pass account with wrong data length. Should handle gracefully.",
    },
    VulnPattern {
        id: "SOL-008",
        name: "Flash Loan Vulnerability",
        severity: Severity::High,
        description: "Balance check before action but not after. Susceptible to flash loan attacks.",
        regex_pattern: r"(?:balance|amount).*(?:before|check|>=|<=).*(?:action|transfer|swap)",
        fix: "Check invariants after all operations: require!(final_balance >= expected);",
        verification: "Simulate flash loan: borrow, action, repay in same transaction.",
    },
    VulnPattern {
        id: "SOL-009",
        name: "Missing Discriminator Check",
        severity: Severity::Medium,
        description: "Account type not verified via discriminator. Wrong account type possible.",
        regex_pattern: r"(?:Account|account).*(?:load|load_mut|try_from_slice)",
        fix: "Anchor handles this automatically. For raw programs: check 8-byte discriminator.",
        verification: "Pass account of wrong type. Should fail discriminator check.",
    },
    VulnPattern {
        id: "SOL-010",
        name: "Rent Exemption Bypass",
        severity: Severity::Low,
        description: "Account may not be rent-exempt. Could be garbage collected.",
        regex_pattern: r"(?:system_program|SystemProgram).*(?:create_account|transfer)",
        fix: "Ensure rent exemption: let rent = Rent::get()?; require!(lamports >= rent.minimum_balance(size));",
        verification: "Create account with minimum lamports. Verify rent-exempt status.",
    },
];

pub fn list_patterns() {
    println!("🛡️  Solana Vulnerability Patterns Database");
    println!("==========================================\n");
    
    for pattern in VULNERABILITY_PATTERNS {
        println!("  [{}] {} - {}", pattern.severity, pattern.id, pattern.name);
        println!("  Description: {}", pattern.description);
        println!("  Fix: {}", pattern.fix);
        println!();
    }
    
    println!("Total: {} patterns loaded", VULNERABILITY_PATTERNS.len());
}
