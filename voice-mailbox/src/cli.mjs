import { once } from 'node:events';
import { readFileSync, statSync } from 'node:fs';
import { basename, extname } from 'node:path';
import { parseArgs } from 'node:util';
import { check, limitBytes, safeMessage } from './common.mjs';
import { getCharacter, getCharacterById, listCharacters } from './config.mjs';
import { importAudio, openMailbox } from './library.mjs';
import { browser, openInBrowser, startServer } from './server.mjs';
import { assertAllowedCharacter, callTool, getLockedCharacter } from './tools.mjs';

const VALID_COMMANDS = new Set([
  'help',
  '-h',
  '--help',
  'open',
  'serve',
  'open-child',
  'status',
  'characters',
  'tags',
  'find',
  'import',
  'speak',
]);

const help = `留声匣 · Antigravity 多角色语音信箱 (Voice Mailbox)

node src/cli.mjs open                     使用本机浏览器打开留声匣和角色音色设置
node src/cli.mjs serve                    在终端显示私有访问地址，Ctrl+C 关闭
node src/cli.mjs status                   查看语音服务与角色音色状态（不联网）
node src/cli.mjs characters               列出已配置的角色与音色映射
node src/cli.mjs tags [服务]              查看该服务的语气/停顿标签示例
node src/cli.mjs find [关键词]            检索已存语音
node src/cli.mjs import "文件.mp3" [--character 角色] [--title 标题] [--folder 分组] [--text 文字稿] [--favorite]
node src/cli.mjs speak --character default --text "你好" [--provider 服务] [--title 标题] [--folder 分组] [--fresh]
node src/cli.mjs speak --character default  从标准输入读取正文并合成（可能计费）

服务可选 elevenlabs / minimax / qwen / moss / compatible / custom。仅在本机设置页或环境变量中提供密钥。`;

async function main([cmd = 'help', ...args]) {
  check(VALID_COMMANDS.has(cmd), '未知命令，请运行 help');
  if (['-h', 'help', '--help'].includes(cmd)) {
    console.log(help);
    return;
  }
  const locked = getLockedCharacter(process.env);
  if (cmd === 'open') {
    check(!args.length, 'open 命令不接受额外参数');
    console.log((await openInBrowser(process.env)).message);
    return;
  }
  const box = openMailbox();
  try {
    if (['serve', 'open-child'].includes(cmd)) {
      check(!args.length, cmd + ' 命令不接受额外参数');
      if (cmd === 'open-child') check(!locked, '单角色锁定模式下禁止打开全局浏览器信箱');
      const { server, url } = await startServer(box);
      try {
        if (cmd === 'open-child') {
          await browser(url);
          process.send?.({ ready: true });
        } else {
          console.log('仅本机可访问，请勿分享此地址。\n' + url);
        }
        await once(server, 'close');
      } finally {
        server.close();
      }
      return;
    }
    let result;
    if (cmd === 'status') {
      check(!args.length, 'status 命令不接受额外参数');
      result = await callTool(box, 'voice_status', {}, { env: process.env, isUiClient: false });
    } else if (cmd === 'characters') {
      check(!args.length, 'characters 命令不接受额外参数');
      const rows = locked
        ? [getCharacterById(box.db, locked)].filter(Boolean)
        : listCharacters(box.db);
      result = rows.map((c) => ({
        id: c.id,
        name: c.name,
        provider: c.effectiveProvider,
        followsDefaultProvider: !c.provider,
        voice: c.effectiveVoice,
        model: c.model,
        note: c.note,
      }));
    } else if (cmd === 'tags') {
      check(args.length <= 1, 'tags 最多接受一个服务参数');
      result = await callTool(box, 'voice_tags', args[0] ? { provider: args[0] } : {}, {
        env: process.env,
        isUiClient: false,
      });
    } else if (cmd === 'find') {
      result = await callTool(box, 'voice_find', { query: args.join(' ') }, {
        env: process.env,
        isUiClient: false,
      });
    } else if (['speak', 'import'].includes(cmd)) {
      const opt = {
        character: { type: 'string' },
        title: { type: 'string' },
        folder: { type: 'string' },
        text: { type: 'string' },
        favorite: { type: 'boolean' },
      };
      if (cmd === 'speak') {
        Object.assign(opt, { provider: { type: 'string' }, fresh: { type: 'boolean' } });
      }
      const { values, positionals } = parseArgs({ args, options: opt, allowPositionals: true });
      if (cmd === 'import') {
        const [file] = positionals;
        check(file && positionals.length === 1, '请指定一个本机音频文件');
        const targetChar = assertAllowedCharacter(locked, values.character) || 'default';
        const charRow = getCharacter(box.db, targetChar, { strictId: Boolean(locked) });
        check(charRow, `未找到角色「${targetChar}」，请先在留声匣中创建该角色`);
        const st = statSync(file);
        check(st.isFile() && st.size <= limitBytes, '请指定小于 32 MiB 的音频文件');
        const record = importAudio(box, readFileSync(file), {
          character: charRow.id,
          title: values.title || basename(file, extname(file)).slice(0, 96),
          folder: values.folder,
          transcript: values.text,
          favorite: values.favorite,
        });
        result = {
          id: record.id,
          character: record.character,
          title: record.title,
          reused: !!record.reused,
        };
      } else {
        check(!positionals.length, '请用 --text 或标准输入提供稿件');
        if (!values.text) {
          check(!process.stdin.isTTY, '请提供朗读文字');
          let text = '';
          process.stdin.setEncoding('utf8');
          for await (const part of process.stdin) {
            text += part;
            check(text.length <= 8192, '朗读内容过长');
          }
          values.text = text;
        }
        result = await callTool(box, 'voice_speak', values, {
          env: process.env,
          isUiClient: false,
        });
      }
    }
    console.log(JSON.stringify(result, null, 2));
  } finally {
    box.close();
  }
}

main(process.argv.slice(2)).catch((e) => {
  console.error(safeMessage(e));
  process.exitCode = 1;
});
