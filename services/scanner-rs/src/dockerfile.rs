//! Dockerfile parser.
//! Parses Dockerfile instructions with line continuations, comment/blank skipping,
//! and UTF-8 boundary checking.

use crate::model::ScanError;

/// A single Dockerfile instruction.
#[derive(Debug, Clone, PartialEq)]
pub struct DockerInstruction {
    pub instruction: String,
    pub args: String,
    pub line: u32,
    pub original: String,
}

/// The full parsed Dockerfile document.
#[derive(Debug, Clone, PartialEq)]
pub struct DockerfileDocument {
    pub instructions: Vec<DockerInstruction>,
}

/// Parse a Dockerfile string into a `DockerfileDocument`.
///
/// # Errors
/// Returns `ScanError::Utf8` if the input is not valid UTF-8.
pub fn parse_dockerfile(input: &str, _file: &str) -> Result<DockerfileDocument, ScanError> {
    // Validate UTF-8 at the boundary
    let bytes = input.as_bytes();
    let is_utf8 = std::str::from_utf8(bytes);
    if let Err(e) = is_utf8 {
        return Err(ScanError::Utf8(e));
    }

    let mut instructions = Vec::new();
    let lines: Vec<&str> = input.lines().collect();
    let total_lines = lines.len();
    let mut i = 0;
    let mut line_num = 1; // 1-based line number tracker

    // Helper: count trailing backslashes on a raw line string
    fn count_trailing_backslashes(line: &str) -> usize {
        line.chars().rev().take_while(|c| *c == '\\').count()
    }

    // Helper: strip trailing backslashes from a string
    fn strip_trailing_bs(line: &str) -> String {
        let cnt = count_trailing_backslashes(line);
        if cnt == 0 {
            line.to_string()
        } else {
            line[..line.len() - cnt].to_string()
        }
    }

    while i < total_lines {
        let raw_line = lines[i];

        // Skip blank lines (after trimming)
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            i += 1;
            line_num += 1;
            continue;
        }

        // Skip comment lines (# after optional leading whitespace)
        if trimmed.starts_with('#') {
            i += 1;
            line_num += 1;
            continue;
        }

        // Start of an instruction. Record the line number.
        let instruction_start_line = line_num;

        // Build the full instruction text, handling line continuations.
        // A line ending with \ (odd number of trailing backslashes) continues
        // onto the next line. The trailing \ is stripped and lines are joined
        // with a single space.
        let mut full_text = String::from(raw_line);
        let lines_consumed = 1;

        // Check if the current line has trailing \ (odd count = continue)
        let init_trailing = count_trailing_backslashes(raw_line);

        if init_trailing % 2 == 1 {
            // Strip the trailing backslash(es) from the initial line
            full_text = strip_trailing_bs(raw_line);

            // Read continuation lines
            i += 1; // move past the initial line

            while i < total_lines {
                let cont_raw = lines[i];
                let cont_trimmed = cont_raw.trim();

                // Skip blank comment lines within continuation (terminate it)
                if cont_trimmed.is_empty() || cont_trimmed.starts_with('#') {
                    break;
                }

                // Strip trailing backslashes from the continuation line
                let cont_content = strip_trailing_bs(cont_trimmed);

                // Add continuation line content with a single space
                if !full_text.ends_with(' ') {
                    full_text.push(' ');
                }
                full_text.push_str(&cont_content);

                i += 1;

                // Check if the line we just added has trailing \ (odd count = continue)
                if i > 0 {
                    let just_trailing = count_trailing_backslashes(lines[i - 1]);
                    if just_trailing % 2 != 1 {
                        // Even trailing backslashes (or zero) - no more continuations
                        break;
                    }
                    // Odd - continue to next line (naturally, loop will iterate)
                } else {
                    break;
                }
            }
        }

        // If init_trailing % 2 == 0, no continuation - i stays at current position
        // but we need to advance past this line
        i += 1;

        // Now parse the instruction from the collected text
        // First whitespace-delimited token = instruction, canonicalized to UPPERCASE
        let parts: Vec<&str> = full_text.splitn(2, char::is_whitespace).collect();

        if parts.is_empty() {
            line_num += lines_consumed;
            continue;
        }

        let instruction_token = parts[0];
        let instruction = instruction_token.to_uppercase();
        let args = if parts.len() > 1 {
            parts[1].trim().to_string()
        } else {
            String::new()
        };

        instructions.push(DockerInstruction {
            instruction,
            args,
            line: instruction_start_line,
            original: full_text.clone(),
        });

        // Advance line_num past all consumed lines
        line_num += lines_consumed;
    }

    // Sort instructions by line number using sort_by_key
    instructions.sort_by_key(|a| a.line);

    Ok(DockerfileDocument { instructions })
}

/// Parse Dockerfile from raw bytes, validating UTF-8 first.
///
/// This is a public helper that takes bytes, validates UTF-8, then calls `parse_dockerfile`.
pub fn parse_dockerfile_bytes(bytes: &[u8], file: &str) -> Result<DockerfileDocument, ScanError> {
    let input = std::str::from_utf8(bytes).map_err(ScanError::from)?;
    parse_dockerfile(input, file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScanError;

    #[test]
    fn parse_basic_instructions() {
        let input = "FROM ubuntu:20.04\nRUN apt-get update\nUSER root\nCOPY . /app";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 4);

        let insts: Vec<&str> = result
            .instructions
            .iter()
            .map(|i| i.instruction.as_str())
            .collect();
        assert!(insts.contains(&"FROM"));
        assert!(insts.contains(&"RUN"));
        assert!(insts.contains(&"USER"));
        assert!(insts.contains(&"COPY"));

        // Check args
        let args: Vec<&str> = result
            .instructions
            .iter()
            .map(|i| i.args.as_str())
            .collect();
        assert_eq!(args[0], "ubuntu:20.04"); // FROM args
        assert_eq!(args[1], "apt-get update"); // RUN args
        assert_eq!(args[2], "root"); // USER args
        assert_eq!(args[3], ". /app"); // COPY args

        // Check lines
        let lines: Vec<u32> = result.instructions.iter().map(|i| i.line).collect();
        assert_eq!(lines, vec![1, 2, 3, 4]);
    }

    #[test]
    fn parse_multiline_continuation() {
        let input = "RUN apt-get update && \\\n    apt-get install -y curl";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.instructions[0].instruction, "RUN");
        assert_eq!(result.instructions[0].line, 1);
        // args should contain both parts joined with space, trailing \ removed
        assert_eq!(
            result.instructions[0].args,
            "apt-get update && apt-get install -y curl"
        );
    }

    #[test]
    fn parse_multiline_continuation_three_lines() {
        // Three-line continuation test
        let input = "RUN apt-get update && \\\n    apt-get install -y curl && \\\n    rm -rf /var/lib/apt/lists/*";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.instructions[0].instruction, "RUN");
        assert_eq!(result.instructions[0].line, 1);
        // All three parts joined
        assert_eq!(
            result.instructions[0].args,
            "apt-get update && apt-get install -y curl && rm -rf /var/lib/apt/lists/*"
        );
    }

    #[test]
    fn parse_heredoc_and_env() {
        let input = "ENV FOO=bar\nENV \"QUOTED=value\"\nADD file.txt /dest";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 3);
        assert_eq!(result.instructions[0].instruction, "ENV");
        assert_eq!(result.instructions[0].args, "FOO=bar");
        assert_eq!(result.instructions[1].instruction, "ENV");
        assert_eq!(result.instructions[1].args, "\"QUOTED=value\"");
        assert_eq!(result.instructions[2].instruction, "ADD");
        assert_eq!(result.instructions[2].args, "file.txt /dest");
    }

    #[test]
    fn unknown_instruction_tolerated() {
        let input = "UNKNOWN_CMD foo";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.instructions[0].instruction, "UNKNOWN_CMD");
        assert_eq!(result.instructions[0].args, "foo");
        assert_eq!(result.instructions[0].line, 1);
    }

    #[test]
    fn empty_and_comment_lines_skipped() {
        let input = "# comment\n\nFROM alpine";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.instructions[0].instruction, "FROM");
        assert_eq!(result.instructions[0].args, "alpine");
        assert_eq!(result.instructions[0].line, 3);
    }

    #[test]
    fn utf8_invalid_returns_error() {
        // parse_dockerfile takes &str, so caller must ensure UTF-8
        let valid_input = "FROM alpine";
        let result = parse_dockerfile(valid_input, "Dockerfile");
        assert!(result.is_ok());

        let result_bytes = parse_dockerfile_bytes(&[0x46, 0x52, 0x4F, 0x4D, 0xFF], "Dockerfile");
        assert!(matches!(result_bytes, Err(ScanError::Utf8(_))));
    }

    #[test]
    fn parse_arg_and_onbuild() {
        let input = "ARG VERSION=1.0\nONBUILD RUN echo test";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 2);
        assert_eq!(result.instructions[0].instruction, "ARG");
        assert_eq!(result.instructions[0].args, "VERSION=1.0");
        assert_eq!(result.instructions[0].line, 1);
        assert_eq!(result.instructions[1].instruction, "ONBUILD");
        assert_eq!(result.instructions[1].args, "RUN echo test");
        assert_eq!(result.instructions[1].line, 2);
    }

    #[test]
    fn parse_ignore_directive_and_case_insensitivity() {
        let input = "# syntax=docker/dockerfile:1\nfrom alpine";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        assert_eq!(result.instructions.len(), 1);
        assert_eq!(result.instructions[0].instruction, "FROM");
        assert_eq!(result.instructions[0].args, "alpine");
        assert_eq!(result.instructions[0].line, 2);
    }

    #[test]
    fn instructions_sorted_by_line() {
        let input = "FROM alpine\nRUN echo 1\nRUN echo 2";
        let result = parse_dockerfile(input, "Dockerfile").unwrap();
        let lines: Vec<u32> = result.instructions.iter().map(|i| i.line).collect();
        assert_eq!(lines, vec![1, 2, 3]);
        // Verify sorted
        for idx in 1..result.instructions.len() {
            assert!(result.instructions[idx].line >= result.instructions[idx - 1].line);
        }
    }

    #[test]
    fn empty_input_returns_empty_document() {
        let result = parse_dockerfile("", "Dockerfile");
        assert!(result.is_ok());
        assert_eq!(result.unwrap().instructions.len(), 0);
    }

    #[test]
    fn parse_dockerfile_bytes_utf8_error() {
        let result = parse_dockerfile_bytes(&[0x46, 0x52, 0x4F, 0x4D, 0xFF], "Dockerfile");
        assert!(matches!(result, Err(ScanError::Utf8(_))));
    }
}
