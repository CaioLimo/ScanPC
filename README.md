# ScanPC

Scanner de segurança **somente leitura** para Windows 10/11. Não apaga nem altera nada.

## Como usar

1. Baixe o ZIP (Code > Download ZIP) e **extraia** a pasta inteira (botão direito > Extrair tudo). Não rode o `.bat` de dentro do ZIP.
2. Clique com o botão direito em `ScanPC.bat` e escolha **Executar como administrador**.
3. Ao terminar, o relatório abre no navegador (`ScanPC-<data>.html` e `.csv` na Área de Trabalho).

Opções (PowerShell como administrador, dentro da pasta):

```powershell
powershell -ExecutionPolicy Bypass -File .\ScanPC.ps1 -WatchMinutes 15      # vigia a rede por 15 min (pega envio periódico de arquivos)
powershell -ExecutionPolicy Bypass -File .\ScanPC.ps1 -DefenderFullScan     # + varredura completa do Defender (lê o disco todo, demora horas)
powershell -ExecutionPolicy Bypass -File .\ScanPC.ps1 -RecentDays 90 -SkipFiles
```

## O que verifica

| Área | Verificação |
|---|---|
| Processos ocultos | Testa todos os PIDs direto no kernel (OpenProcess) e compara com a lista do Windows. Processo que existe mas não aparece = rootkit |
| Processos | Arquivo apagado após iniciar, nome de sistema na pasta errada, nome parecido (`svch0st.exe`), pai errado (`lsass` fora do `wininit`), sem assinatura, rodando de AppData/Temp, linha de comando ofuscada |
| Rede | Quem está conectado à internet e quem escuta portas; monitor opcional por N minutos |
| Inicialização | Run/RunOnce (todos os usuários), pasta Inicializar, Winlogon, IFEO (sethc/utilman/taskmgr), AppInit/AppCert, pacotes LSA, modo de teste de drivers |
| Tarefas agendadas | Comandos suspeitos, tarefas ocultas (arquivo sem registro e técnica Tarrask) |
| Serviços/drivers | Binário e DLL de svchost sem assinatura, driver sem assinatura, serviço no Registro que o Windows não lista |
| WMI | Consumidores de evento que executam comandos/scripts |
| Acesso remoto | AnyDesk, TeamViewer, VNC, ngrok etc. e nomes de RATs conhecidos; RDP; contas ocultas/convidado |
| Defender | Desligado, exclusões, definições velhas, ameaças detectadas |
| Eventos | Serviços instalados, Defender desligado/exclusões, scripts PowerShell suspeitos, logins RDP, contas criadas |
| Arquivos | Extensão dupla (`foto.jpg.exe`), executáveis/DLLs/scripts recentes sem assinatura ou ocultos em pastas de usuário |
| Hosts/proxy | Redirecionamento de bancos/Google/Microsoft, bloqueio de antivírus, proxy/PAC |

Achados com arquivo trazem o SHA-256 e um link para consultar no VirusTotal (só o hash, nada é enviado).

## Limitações

- Um rootkit de kernel pode enganar qualquer programa rodando no mesmo Windows. Resultado limpo não é garantia: rode também a **Verificação Offline do Defender** (`Start-MpWDOScan` ou Segurança do Windows > Opções de verificação).
- Não analisa memória (injeção em processos legítimos); isso fica com o Defender.
- Itens "Média" podem ser legítimos (programa sem assinatura, ferramenta remota que você instalou). Confira antes de remover qualquer coisa.
