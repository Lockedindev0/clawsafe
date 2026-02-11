#!/usr/bin/env node

import { Command } from 'commander';
import chalk from 'chalk';
import { scanSkill, scanAll, scanUrl, outputResult } from '../src/index.js';

const VERSION = '1.0.0';

const program = new Command();

program
  .name('clawsafe')
  .description('Security scanner for OpenClaw skills. Don\'t let bad skills crack your shell.')
  .version(VERSION);

program
  .command('scan <path>')
  .description('Scan a single skill directory for security threats')
  .option('-f, --format <format>', 'Output format: table or json', 'table')
  .option('-v, --verbose', 'Show detailed findings', false)
  .option('--ci', 'CI mode: exit with code 1 if skill is dangerous', false)
  .action(async (skillPath, options) => {
    try {
      const result = await scanSkill(skillPath, options);
      outputResult(result, options.format, { verbose: options.verbose });

      if (options.ci && result.score.verdict === 'DANGEROUS') {
        process.exit(1);
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${err.message}`));
      process.exit(2);
    }
  });

program
  .command('scan-all')
  .description('Scan all installed OpenClaw skills in ~/.openclaw/workspace/skills/')
  .option('-f, --format <format>', 'Output format: table or json', 'table')
  .option('-v, --verbose', 'Show detailed findings', false)
  .option('--ci', 'CI mode: exit with code 1 if any skill is dangerous', false)
  .action(async (options) => {
    try {
      const results = await scanAll(options);
      let hasDangerous = false;

      for (const result of results) {
        outputResult(result, options.format, { verbose: options.verbose });
        if (result.score.verdict === 'DANGEROUS') {
          hasDangerous = true;
        }

        // Add separator between skills in table mode
        if (options.format !== 'json' && results.indexOf(result) < results.length - 1) {
          console.log(chalk.dim('\u2500'.repeat(60)));
        }
      }

      // Summary
      if (options.format !== 'json') {
        console.log('');
        console.log(chalk.cyan.bold(`\uD83D\uDCCB Summary: ${results.length} skill(s) scanned`));
        const safe = results.filter((r) => r.score.verdict === 'SAFE').length;
        const caution = results.filter((r) => r.score.verdict === 'CAUTION').length;
        const dangerous = results.filter((r) => r.score.verdict === 'DANGEROUS').length;
        console.log(`   \u2705 Safe: ${safe}  \u26A0\uFE0F  Caution: ${caution}  \u274C Dangerous: ${dangerous}`);
        console.log('');
      }

      if (options.ci && hasDangerous) {
        process.exit(1);
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${err.message}`));
      process.exit(2);
    }
  });

program
  .command('scan-url <url>')
  .description('Clone and scan a skill from a GitHub URL before installing')
  .option('-f, --format <format>', 'Output format: table or json', 'table')
  .option('-v, --verbose', 'Show detailed findings', false)
  .option('--ci', 'CI mode: exit with code 1 if skill is dangerous', false)
  .action(async (url, options) => {
    try {
      console.log(chalk.cyan(`Cloning ${url}...`));
      const result = await scanUrl(url, options);
      outputResult(result, options.format, { verbose: options.verbose });

      if (options.ci && result.score.verdict === 'DANGEROUS') {
        process.exit(1);
      }
    } catch (err) {
      console.error(chalk.red(`Error: ${err.message}`));
      if (err.message.includes('git')) {
        console.error(chalk.dim('Make sure git is installed and the URL is accessible.'));
      }
      process.exit(2);
    }
  });

program.parse();
