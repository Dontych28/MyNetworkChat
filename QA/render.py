"""Take light-background screenshots of local evidence pages, not of Wireshark or the IDE."""
from pathlib import Path
import time, html as H, json, shutil, subprocess as S, tempfile
qa=Path(__file__).resolve().parent
r=qa.parent
ev=qa/'evidence'
shots=r/'Отчет'/'Скриншоты'
shots.mkdir(parents=True,exist_ok=True)
def J(n):return json.loads((ev/(n+'.json')).read_text(encoding='utf-8-sig'))
def L(n):
    b=(ev/n).read_bytes()
    return b.decode('utf16' if b[:2] in (b'\xff\xfe',b'\xfe\xff') else 'utf-8-sig').splitlines()
functional=J('functional');load=J('load');pair=J('pair');console=J('console_input')
sig=functional['exe_sha256'][:16]
pages=[]
def page(name,title,source,t,rows,note,height):
    pages.append((name,title,source,t,rows,note,height))
inter=functional['beacon_intervals_s'];udp=[line for line in L('functional.log') if 'UDP ' in line]
peers=[line for line in L('functional.log') if ('Misha  ' in line or 'Nazar  ' in line or 'Artem  ' in line)]
page('01_UDP','UDP: маяки и обнаружение трёх соседей','functional.log, functional.json','Пакеты получил тестовый UDP-сокет. Это журнал loopback, не окно Wireshark.',
     udp+['', 'Интервалы: '+' / '.join(str(n)+' с' for n in inter),'', 'Вывод /list:']+peers,
     'После BYE запись 1208 исчезла. После 11,25 с молчания список опустел.',695)
ss=[s.split('TCP received ',1)[1] for s in L('functional.log') if 'TCP received ' in s]
rows=[]
for s in ss:
    a,b=s.split('  ; sent ')
    rows.extend(['MSG  '+a,'ACK  '+b,''])
page('02_TCP','TCP: сообщения и ответы приложения','functional.log, pair.log','Реальные строки протокола с локальных TCP-соединений.',
     rows[:-1],'ACK в данных чата подтверждает приём сообщения приложением. TCP-флаги SYN/SYN-ACK/ACK этим журналом не измеряются.',560)
rows=['Сообщ.    Дескрипторы    Потоки      Private, байт    Working set, байт']
for n,d in load['resources'].items():rows.append(f'{n:>5}     {d["handles"]:>9}    {d["threads"]:>6}      {d["private_bytes"]:>13,}    {d["working_set"]:>15,}'.replace(',',' '))
rows+=['',f'Подтверждённых TCP-соединений: {load["connections_with_ack"]} / 200.',f'/exit: код 0; завершение за {load["exit_s"]:.3f} с.']
page('03_Ресурсы','Нагрузка: 200 сообщений, 200 ответов','load.json, load.log','Каждое сообщение передавалось по новому локальному TCP-соединению.',rows,'Дескрипторы и число потоков сравнивались после ответа. Результат относится к этому прогону.',560)
page('04_Unicode','Быстрый русский ввод в консоли Windows','console_input.json, pair.log','Тест направил клавиатурные события в отдельную консоль; программа читала их через ReadConsoleW.',
    [f'Введено символов: {console["chars"]}     Пробелов: {console["spaces"]}     UTF-8: {console["utf8_bytes"]} байт',
     f'Время постановки клавиш в очередь: {console["enqueue_ms"]} мс',
     f'Курсор до ввода: {console["cursor_before"]}; после ввода: {console["cursor_after_typing"]}',
     f'Перед Enter процесс жив: {console["alive_before_enter"]}',
     f'Полученные байты совпали с введённым текстом: {console["wire_bytes_equal"]}',
     f'/exit: код {console["exit_code"]}; завершение за {console["exit_s"]:.3f} с.'],
     'Отдельный прогон двух EXE с перенаправленным stdin также передал все 781 символ (1425 байт).',510)
page('05_Формат','Проверка формата: 7 контрольных примеров','formats.py, formats.log','Примеры поданы тому же парсеру, который разбирает пакеты в чате. Сеть не использовалась.',L('formats.log'),
    'VALID означает приём корректного формата; INVALID означает ожидаемый отказ парсера.',560)
dbgpath=ev/'debug_stacks.json'
if dbgpath.exists():
    d=J('debug_stacks')
    if d.get('status')=='PASS':
        proof=[f'{d["file"]}:{d["line"]}  {d["condition"]}',f'Поток остановки: {d["hit_thread"]}   client = {d["client"]}',str(d['frame']),'']
        for t in d['threads']:
            calls=[str(x) for x in t['frames'] if 'MyNetworkChat' in str(x) or any(v in str(x) for v in ['TcpServer','UdpSocket','commands(','Console::read','sleep_for','chat('])]
            proof.append(f'TID {t["tid"]}: '+(' → '.join(calls[:2]) if calls else (str(t['frames'][0]) if t['frames'] else 'нет доступного кадра'))[:85])
        page('06_Отладка','Остановка после accept: активные потоки','debug_stacks.json, debugger.log','Данные сняты отладчиком Visual Studio Insiders. Печатный вид, не снимок его интерфейса.',proof,
          'Полные доступные стеки всех потоков находятся в debug_stacks.json.',max(530,236+len(proof)*32))
if (ev/'loop_contract.json').exists() and J('loop_contract')['status']=='PASS':
    page('07_Пакеты','Проверка формата на UDP и TCP','loop_contract.log, loop_contract.json',
         'Четыре коротких учебных примера отправлены в собственный тестовый процесс на 127.0.0.51:49500.',
         L('loop_contract.log'),'После четырёх примеров список пуст, обычное сообщение принято и подтверждено; /exit штатный.',570)
browser=Path(r'C:\Program Files\Google\Chrome\Application\chrome.exe')
for name,title,source,t,rows,note,height in pages:
    content='''<!doctype html><meta charset="UTF-8"><style>
    *{box-sizing:border-box}html,body{margin:0;background:#fff;color:#17212b;font:22px "Segoe UI",sans-serif}main{padding:25px 35px}small{font:600 16px "Segoe UI";color:#38576d}h1{font:700 33px "Segoe UI";margin:8px 0 7px}p{margin:9px 0 16px;line-height:1.28}pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid #becbd2;border-left:5px solid #36566c;padding:14px 18px;font:21px/1.35 Consolas,"Courier New",monospace;margin:0}footer{margin-top:15px;color:#31495a;font:18px/1.35 "Segoe UI"}address{font:15px "Segoe UI";color:#455c68;margin-top:12px}</style>'''
    footer=('Debug x64' if name.startswith('06') else 'Release x64 · '+sig)
    content+=f'<main><small>MyNetworkChat · {footer} · Windows / loopback</small><h1>{H.escape(title)}</h1><p>{H.escape(t)}</p><pre>{H.escape(chr(10).join(rows))}</pre><footer>{H.escape(note)}</footer><address>Источник: {H.escape(source)}. Печатное представление протокола проверки.</address></main>'
    file=ev/(name+'.html');file.write_text(content,encoding='utf8')
    with tempfile.TemporaryDirectory(prefix='qa-print-',dir=qa,ignore_cleanup_errors=True) as prof:
        shot=shots/(name+'.png')
        cmd=[str(browser),'--headless=new','--disable-gpu','--disable-background-networking','--disable-component-update','--no-first-run','--disable-extensions','--hide-scrollbars','--no-default-browser-check','--user-data-dir='+prof,'--window-size=1280,'+str(height),'--screenshot='+str(shot),file.as_uri()]
        result=S.run(cmd,stdout=S.DEVNULL,stderr=S.PIPE,timeout=25,creationflags=S.CREATE_NO_WINDOW)
        for _ in range(80):
            if shot.exists() and shot.stat().st_size>10000: break
            time.sleep(.1)
        assert shot.exists() and shot.read_bytes()[:8]==b'\x89PNG\r\n\x1a\n',(name,result.stderr[-700:])
        print(name,shot.stat().st_size)
