# ==============================================================================
# SISTEMA DE GESTÃO DE INVENTÁRIO DE MERCADO
# ------------------------------------------------------------------------------
# Visão geral do programa:
#   1. O usuário faz login (credenciais guardadas como hash SHA-256 no login.txt).
#   2. O inventário é lido do inventario.csv (cifrado com Cifra de César) e
#      carregado em um dicionário na memória.
#   3. O usuário opera o estoque por um menu (adicionar, remover, atualizar,
#      buscar, ordenar, estatísticas).
#   4. Ao sair, tudo é cifrado novamente e gravado no inventario.csv.
# ==============================================================================

# hashlib: biblioteca padrão para gerar hashes (usada para proteger usuário/senha)
import hashlib
# os: usada para manipular caminhos de arquivos e verificar se arquivos existem
import os
# string: fornece constantes prontas (letras minúsculas, maiúsculas, dígitos)
import string

# O PDF exige que login.txt (e o inventário) fiquem no MESMO diretório do programa,
# então usamos o caminho do próprio script e não o diretório de onde ele foi executado.
# __file__ = caminho deste script; abspath converte para caminho absoluto;
# dirname extrai somente a pasta onde o script está.
DIRETORIO_PROGRAMA = os.path.dirname(os.path.abspath(__file__))
# os.path.join monta o caminho completo do arquivo de forma compatível com qualquer SO
ARQUIVO_LOGIN = os.path.join(DIRETORIO_PROGRAMA, "login.txt")
ARQUIVO_INVENTARIO = os.path.join(DIRETORIO_PROGRAMA, "inventario.csv")

# Alfabeto usado pela Cifra de César: lista todos os caracteres que podem ser
# cifrados. Cada caractere é "deslocado" dentro desta sequência.
# Inclui letras (com e sem acento), dígitos e símbolos comuns em nomes de produtos.
ALFABETO = (
    string.ascii_lowercase          # a-z
    + string.ascii_uppercase        # A-Z
    + string.digits                 # 0-9
    + "áàâãéêíóôõúçÁÀÂÃÉÊÍÓÔÕÚÇ"   # vogais acentuadas e cedilha
    + " .,-_/()%$@!?:+*#&"          # espaço e símbolos (note que ';' NÃO está aqui,
                                    # pois ele é o separador de campos do CSV)
)
# Segurança: se houvesse caractere repetido no alfabeto, a decifragem ficaria
# ambígua. O assert interrompe o programa na hora caso isso aconteça.
assert len(set(ALFABETO)) == len(ALFABETO)

# Deslocamento padrão da Cifra de César (cada caractere avança 3 posições)
CHAVE_PADRAO = 3
# Quantas vezes o usuário pode errar o login antes do programa encerrar
MAX_TENTATIVAS = 3


# ==============================================================================
# 1. FUNÇÕES DE SEGURANÇA E AUTENTICAÇÃO
# ==============================================================================

def gerar_hash(texto: str) -> str:
    """Gera o hash SHA-256 para salvar credenciais com segurança."""
    # encode transforma o texto em bytes (exigência do hashlib);
    # hexdigest devolve o hash como texto hexadecimal de 64 caracteres.
    # O hash é "de mão única": não dá para recuperar a senha original a partir dele,
    # então o login compara o hash digitado com o hash salvo.
    return hashlib.sha256(texto.encode("utf-8")).hexdigest()

def cifrar_cesar(texto: str, chave: int = CHAVE_PADRAO) -> str:
    # Cifra de César: troca cada caractere pelo que está 'chave' posições à frente
    # no ALFABETO. Usada para ofuscar os dados gravados no inventario.csv.
    n = len(ALFABETO)       # tamanho do alfabeto (usado para "dar a volta" no fim)
    resultado = ""          # texto cifrado, montado caractere a caractere
    for char in texto:
        pos = ALFABETO.find(char)   # posição do caractere no alfabeto (-1 se não existir)
        if pos == -1:
            # Caractere fora do alfabeto (ex.: ';' ou quebra de linha): mantém como está
            resultado += char
        else:
            # O operador % faz o deslocamento "circular": passando do último
            # caractere, volta para o início do alfabeto
            resultado += ALFABETO[(pos + chave) % n]
    return resultado

def decifrar_cesar(texto_cifrado: str, chave: int = CHAVE_PADRAO) -> str:
    # Decifrar é o mesmo que cifrar com a chave NEGATIVA (anda para trás)
    return cifrar_cesar(texto_cifrado, -chave)

def carregar_inventario(dicionario_produtos: dict, criar_se_ausente: bool = False) -> bool:
    """Verifica se o inventario.csv existe, decifra e carrega na memória."""
    # Retorno: True se o programa pode continuar; False se deve encerrar.

    # Primeiro uso do sistema: o fluxo do PDF manda criar um inventario.csv vazio
    # automaticamente, sem perguntar nada.
    if not os.path.exists(ARQUIVO_INVENTARIO) and criar_se_ausente:
        # Abrir em modo "w" cria o arquivo; close() fecha em seguida (fica vazio)
        open(ARQUIVO_INVENTARIO, "w", encoding="utf-8").close()
        print("\nPrimeiro acesso: arquivo 'inventario.csv' vazio criado.")
        return True

    # Caso o arquivo sumiu depois do primeiro acesso, o usuário decide o que fazer
    if not os.path.exists(ARQUIVO_INVENTARIO):
        print("\n[ALERTA] O arquivo 'inventario.csv' não foi encontrado!")
        print("1 - Criar um novo arquivo de inventário vazio")
        print("2 - Sair para colocar o arquivo no local correto e reiniciar o programa")
        
        opcao = input("Escolha uma opção (1 ou 2): ").strip()
        if opcao == '1':
            # O bloco 'with' garante que o arquivo seja fechado automaticamente;
            # 'pass' porque só queremos criar o arquivo vazio
            with open(ARQUIVO_INVENTARIO, "w", encoding="utf-8") as f:
                pass
            print("Novo arquivo 'inventario.csv' criado com sucesso!")
            return True
        else:
            # Qualquer opção diferente de '1' encerra o programa
            print("Encerrando o programa.")
            return False

    # Arquivo existe: lê linha a linha, decifra cada campo e preenche o dicionário.
    # try/except evita que o programa quebre se o arquivo estiver corrompido.
    try:
        with open(ARQUIVO_INVENTARIO, "r", encoding="utf-8") as f:
            for linha in f:
                linha = linha.strip()   # remove espaços e o '\n' do fim da linha
                if not linha:
                    continue            # ignora linhas em branco
                # Cada linha tem 5 campos cifrados separados por ';':
                # id;nome;quantidade;preço;importado
                campos = linha.split(";")
                if len(campos) != 5:
                    # Linha fora do formato esperado: avisa e pula (mostra só o início)
                    print(f"[AVISO] Linha ignorada (formato inválido): {linha[:30]}...")
                    continue
                # Decifra cada campo e converte para o tipo correto
                id_prod = int(decifrar_cesar(campos[0]))
                nome = decifrar_cesar(campos[1])
                qtd = int(decifrar_cesar(campos[2]))
                preco = float(decifrar_cesar(campos[3]))
                # O campo "importado" foi salvo como texto "True"/"False";
                # aqui vira booleano comparando em minúsculas
                importado = decifrar_cesar(campos[4]).lower() == "true"

                # Guarda no dicionário: chave = ID, valor = lista com os demais dados
                dicionario_produtos[id_prod] = [nome, qtd, preco, importado]
        
        print("\n[SUCESSO] Dados do inventário decifrados e carregados na memória!")
        return True
    except Exception as e:
        # Qualquer erro de leitura/conversão cai aqui (ex.: arquivo alterado à mão)
        print(f"\n[ERRO] Falha ao ler/decifrar o arquivo de inventário: {e}")
        return False

def realizar_login() -> bool:
    """Gerencia o primeiro acesso e o login do usuário via login.txt."""
    # Retorno: True se autenticou; False se errou demais ou cadastro inválido.

    # Se login.txt não existe (ou está vazio), é o primeiro acesso:
    # o usuário define as credenciais iniciais.
    if not os.path.exists(ARQUIVO_LOGIN) or os.path.getsize(ARQUIVO_LOGIN) == 0:
        print("=== PRIMEIRO ACESSO: CADASTRO DE CREDENCIAIS INICIAIS ===")
        usuario = input("Defina o nome de usuário: ").strip()
        senha = input("Defina a senha: ").strip()

        # Não aceita credenciais vazias
        if not usuario or not senha:
            print("Usuário e senha não podem ser vazios.")
            return False

        # Grava apenas os HASHES (nunca o texto puro): "hash_usuario;hash_senha"
        with open(ARQUIVO_LOGIN, "w", encoding="utf-8") as f:
            f.write(f"{gerar_hash(usuario)};{gerar_hash(senha)}\n")

        print("Credenciais cadastradas com sucesso!\n")

    print("=== TELA DE LOGIN ===")
    # Dá ao usuário até MAX_TENTATIVAS chances de acertar
    for tentativa in range(1, MAX_TENTATIVAS + 1):
        user_in = input("Usuário: ").strip()
        pass_in = input("Senha: ").strip()

        # Gera o hash do que foi digitado para comparar com o hash salvo
        hash_u = gerar_hash(user_in)
        hash_p = gerar_hash(pass_in)

        # Lê a única linha do login.txt, no formato "hash_usuario;hash_senha"
        with open(ARQUIVO_LOGIN, "r", encoding="utf-8") as f:
            linha = f.readline().strip()
            if ";" in linha:
                salvo_u, salvo_p = linha.split(";")
                # Só autentica se usuário E senha batem
                if hash_u == salvo_u and hash_p == salvo_p:
                    print("\nAutenticação realizada com sucesso!")
                    return True
        print(f"Usuário ou senha incorretos! (tentativa {tentativa}/{MAX_TENTATIVAS})\n")
    # Saiu do loop sem acertar: esgotou as tentativas
    print("Número máximo de tentativas excedido. Encerrando.")
    return False

def alterar_credenciais():
    """Opção do menu para alterar usuário e senha salvos no login.txt."""
    print("\n=== ALTERAR USUÁRIO E SENHA ===")
    # Pede a senha atual como confirmação antes de permitir qualquer alteração
    senha_atual = input("Senha atual: ").strip()
    with open(ARQUIVO_LOGIN, "r", encoding="utf-8") as f:
        # '_' indica que o hash do usuário é lido mas não será usado aqui
        _, salvo_p = f.readline().strip().split(";")
    if gerar_hash(senha_atual) != salvo_p:
        print("Senha atual incorreta. Alteração cancelada.")
        return
    novo_usuario = input("Novo nome de usuário: ").strip()
    nova_senha = input("Nova senha: ").strip()

    # Só sobrescreve o login.txt se os dois campos novos forem preenchidos
    if novo_usuario and nova_senha:
        with open(ARQUIVO_LOGIN, "w", encoding="utf-8") as f:
            f.write(f"{gerar_hash(novo_usuario)};{gerar_hash(nova_senha)}\n")
        print("Credenciais alteradas com sucesso!")
    else:
        print("Erro: Entrada inválida.")


# ==============================================================================
# 2. FUNÇÕES DO INVENTÁRIO
# ==============================================================================
# Estrutura: dicionario[id] = [nome, quantidade, preco, importado]
#   - id         -> int   (chave única do produto)
#   - nome       -> str
#   - quantidade -> int   (unidades em estoque)
#   - preco      -> float (preço unitário em R$)
#   - importado  -> bool  (True se for produto importado)

LIMITE_SORT_SIMPLES = 100  # até 100 itens: Insertion Sort | acima: Merge Sort


# --- Funções auxiliares de leitura/validação de entrada do usuário ---
# Todas devolvem None quando a entrada é inválida; quem chama verifica isso
# e cancela a operação, evitando que dados errados entrem no inventário.

def ler_inteiro(mensagem: str, minimo: int = 0):
    """Lê um inteiro >= minimo. Retorna None se a entrada for inválida."""
    try:
        valor = int(input(mensagem).strip())
    except ValueError:
        # int() falha se o texto não for um número inteiro (ex.: "abc" ou "3.5")
        print("Erro: digite um número inteiro válido.")
        return None
    if valor < minimo:
        print(f"Erro: o valor deve ser >= {minimo}.")
        return None
    return valor


def ler_preco(mensagem: str):
    """Lê um preço >= 0 (aceita vírgula ou ponto). Retorna None se inválido."""
    try:
        # Troca vírgula por ponto para aceitar "12,50" além de "12.50"
        valor = float(input(mensagem).strip().replace(",", "."))
    except ValueError:
        print("Erro: digite um preço válido (ex.: 12.50).")
        return None
    # Rejeita negativos e valores especiais: 'valor != valor' só é verdadeiro
    # para NaN (not a number); também bloqueia infinito positivo e negativo
    if valor < 0 or valor != valor or valor in (float("inf"), float("-inf")):
        print("Erro: o preço deve ser um número finito maior ou igual a zero.")
        return None
    # Arredonda para 2 casas decimais (centavos)
    return round(valor, 2)


def ler_sim_nao(mensagem: str):
    """Lê s/n. Retorna True/False ou None se inválido."""
    # lower() faz a resposta ser aceita em maiúsculas ou minúsculas
    r = input(mensagem).strip().lower()
    if r in ("s", "sim"):
        return True
    if r in ("n", "nao", "não"):
        return False
    print("Erro: responda com 's' ou 'n'.")
    return None


def nome_valido(nome: str) -> bool:
    """O nome não pode ser vazio, conter ';' nem caracteres fora do alfabeto da cifra."""
    if not nome:
        print("Erro: o nome não pode ser vazio.")
        return False
    # Monta o conjunto de caracteres do nome que NÃO existem no ALFABETO.
    # Isso é necessário porque caracteres fora do alfabeto não seriam cifrados
    # corretamente, e o ';' quebraria o formato do CSV.
    invalidos = sorted({c for c in nome if c not in ALFABETO})
    if invalidos:
        print(f"Erro: caracteres não permitidos no nome: {' '.join(invalidos)}")
        return False
    return True


def formatar_preco(valor: float) -> str:
    # Converte um número para o formato monetário brasileiro (ex.: R$ 1.234,50).
    # O Python formata em padrão americano (1,234.50), então trocamos os
    # separadores usando um marcador temporário "X":
    #   "," -> "X"  |  "." -> ","  |  "X" -> "."
    return f"R$ {valor:,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")


def adicionar_produto(dicionario: dict):
    """Adiciona um novo produto (ID único, validações de todos os campos)."""
    print("\n=== ADICIONAR PRODUTO ===")
    # Cada campo é lido e validado em sequência; se algum for inválido (None),
    # a função termina com 'return' e nada é gravado no dicionário.
    id_prod = ler_inteiro("ID (inteiro positivo): ", minimo=1)
    if id_prod is None:
        return
    # O ID é a chave do dicionário, então precisa ser único
    if id_prod in dicionario:
        print(f"Erro: já existe um produto com o ID {id_prod}.")
        return
    nome = input("Nome: ").strip()
    if not nome_valido(nome):
        return
    qtd = ler_inteiro("Quantidade em estoque: ")
    if qtd is None:
        return
    preco = ler_preco("Preço unitário (R$): ")
    if preco is None:
        return
    importado = ler_sim_nao("Produto importado? (s/n): ")
    if importado is None:
        return
    # Só chega aqui se TODOS os campos foram válidos
    dicionario[id_prod] = [nome, qtd, preco, importado]
    print(f"Produto '{nome}' (ID {id_prod}) adicionado com sucesso!")


def remover_produto(dicionario: dict):
    """Remove um produto pelo ID, com confirmação."""
    print("\n=== REMOVER PRODUTO ===")
    id_prod = ler_inteiro("ID do produto a remover: ", minimo=1)
    if id_prod is None:
        return
    # Verifica se o produto existe antes de tentar remover
    if id_prod not in dicionario:
        print("Erro: produto não encontrado.")
        return
    nome = dicionario[id_prod][0]
    # Pede confirmação para evitar remoções acidentais.
    # 'if confirma' é True só quando a resposta foi "s"/"sim"
    # (None e False caem no else e cancelam a remoção)
    confirma = ler_sim_nao(f"Confirma a remoção de '{nome}'? (s/n): ")
    if confirma:
        del dicionario[id_prod]     # remove a entrada do dicionário
        print("Produto removido com sucesso!")
    else:
        print("Remoção cancelada.")


def atualizar_produto(dicionario: dict):
    """Atualiza dados de um produto existente. ENTER mantém o valor atual."""
    print("\n=== ATUALIZAR PRODUTO ===")
    id_prod = ler_inteiro("ID do produto a atualizar: ", minimo=1)
    if id_prod is None:
        return
    if id_prod not in dicionario:
        print("Erro: produto não encontrado.")
        return
    # Desempacota os dados atuais do produto em variáveis separadas
    nome, qtd, preco, importado = dicionario[id_prod]
    print(f"Atual: {nome} | qtd {qtd} | {formatar_preco(preco)} | importado: {'sim' if importado else 'não'}")
    print("(pressione ENTER para manter o valor atual)")

    # Todas as entradas são validadas antes de gravar: ou atualiza tudo, ou nada.
    # Para cada campo: se o usuário digitar algo, valida e usa o novo valor;
    # se apertar ENTER (texto vazio), mantém o valor atual.

    # --- Nome ---
    novo_nome = input(f"Nome [{nome}]: ").strip()
    if novo_nome and not nome_valido(novo_nome):
        return
    # --- Quantidade ---
    txt = input(f"Quantidade [{qtd}]: ").strip()
    nova_qtd = qtd      # começa com o valor atual
    if txt:
        # isdigit() garante que só há dígitos (rejeita negativos, decimais e letras)
        if not txt.isdigit():
            print("Erro: quantidade inválida.")
            return
        nova_qtd = int(txt)
    # --- Preço ---
    txt = input(f"Preço [{preco:.2f}]: ").strip()
    novo_preco = preco  # começa com o valor atual
    if txt:
        try:
            # Aceita vírgula ou ponto como separador decimal
            novo_preco = round(float(txt.replace(",", ".")), 2)
        except ValueError:
            print("Erro: preço inválido.")
            return
        # Mesma checagem de ler_preco: sem negativos, NaN ou infinito
        if novo_preco < 0 or novo_preco != novo_preco or novo_preco in (float("inf"), float("-inf")):
            print("Erro: preço inválido.")
            return
    # --- Importado ---
    txt = input(f"Importado (s/n) [{'s' if importado else 'n'}]: ").strip().lower()
    novo_imp = importado    # começa com o valor atual
    if txt:
        if txt not in ("s", "sim", "n", "nao", "não"):
            print("Erro: responda com 's' ou 'n'.")
            return
        novo_imp = txt in ("s", "sim")

    # 'novo_nome or nome': se novo_nome for vazio (ENTER), usa o nome antigo.
    # Só grava aqui no final, depois de todas as validações passarem.
    dicionario[id_prod] = [novo_nome or nome, nova_qtd, novo_preco, novo_imp]
    print("Produto atualizado com sucesso!")


# ---------------------------- Ordenação e busca -------------------------------
#
# ESCOLHAS DE IMPLEMENTAÇÃO (ordenação):
#  - Até 100 produtos usamos Insertion Sort: é simples, estável e muito rápido em
#    listas pequenas (custo O(n²) no pior caso, mas n é pequeno).
#  - Acima de 100 produtos usamos Merge Sort: custo O(n log n) garantido, o que
#    compensa o uso extra de memória quando a lista cresce.
#  - A escolha é AUTOMÁTICA, feita pela função ordenar() conforme o tamanho da lista.
#
# ESCOLHAS DE IMPLEMENTAÇÃO (busca):
#  - Busca Linear: percorre o dicionário inteiro comparando o nome (O(n)). Não exige
#    ordenação e aceita nome parcial, por isso é a busca "flexível".
#  - Busca Binária: exige lista ordenada. Convertemos o dicionário em lista de
#    (nome, id), ordenamos com ordenar() e então buscamos em O(log n). Serve para
#    nome exato e, como nomes podem se repetir, devolve todos os que coincidem.
#  - Busca por ID: o ID é a chave do dicionário, então o acesso é direto (O(1)).
#
# Sobre o parâmetro 'chave' das funções de ordenação: é uma função que recebe um
# elemento da lista e devolve o valor usado na comparação (ex.: o nome, o preço).
# Assim o mesmo algoritmo ordena por qualquer critério.

def insertion_sort(lista: list, chave) -> list:
    """Insertion Sort (usado para até 100 itens)."""
    lista = lista[:]    # trabalha em uma CÓPIA para não alterar a lista original
    # Ideia: a parte à esquerda de 'i' já está ordenada; cada novo elemento é
    # inserido na posição correta dentro dela, como ao ordenar cartas na mão.
    for i in range(1, len(lista)):
        atual = lista[i]    # elemento que será inserido
        j = i - 1
        # Desloca para a direita todos os elementos maiores que 'atual'
        # (usa '>' estrito, o que mantém a ordenação estável)
        while j >= 0 and chave(lista[j]) > chave(atual):
            lista[j + 1] = lista[j]
            j -= 1
        # Encontrou o lugar certo: coloca o elemento
        lista[j + 1] = atual
    return lista


def merge_sort(lista: list, chave) -> list:
    """Merge Sort (usado para mais de 100 itens). Estável."""
    # Caso base da recursão: lista com 0 ou 1 elemento já está ordenada
    if len(lista) <= 1:
        return lista[:]
    # Divide: separa a lista ao meio e ordena cada metade recursivamente
    meio = len(lista) // 2
    esq = merge_sort(lista[:meio], chave)
    dir_ = merge_sort(lista[meio:], chave)   # 'dir_' evita conflito com a função dir() do Python
    # Conquista: intercala (merge) as duas metades já ordenadas
    resultado, i, j = [], 0, 0
    while i < len(esq) and j < len(dir_):
        # '<=' (e não '<') garante estabilidade: em empates, o da esquerda vem primeiro
        if chave(esq[i]) <= chave(dir_[j]):
            resultado.append(esq[i]); i += 1
        else:
            resultado.append(dir_[j]); j += 1
    # Uma das metades acabou; o que sobrou da outra já está ordenado e é só anexar
    resultado.extend(esq[i:])
    resultado.extend(dir_[j:])
    return resultado


def ordenar(lista: list, chave) -> list:
    """Escolhe automaticamente o algoritmo conforme o tamanho da lista."""
    # Lista pequena: Insertion Sort. Lista grande: Merge Sort.
    if len(lista) <= LIMITE_SORT_SIMPLES:
        return insertion_sort(lista, chave)
    return merge_sort(lista, chave)


def busca_binaria_nome(lista_ordenada: list, nome: str) -> list:
    """Busca Binária por nome em lista de tuplas (nome_minusculo, id) já ordenada.

    Acha a PRIMEIRA ocorrência do nome (limite inferior) em O(log n) e depois
    percorre as vizinhas iguais, pois nomes repetidos ficam lado a lado.
    Retorna a lista de IDs encontrados (vazia se não existir).
    """
    alvo = nome.lower()     # a lista guarda nomes em minúsculas, então comparamos assim
    # 'ini' e 'fim' delimitam a faixa onde o alvo pode estar (fim é exclusivo)
    ini, fim = 0, len(lista_ordenada)
    while ini < fim:
        meio = (ini + fim) // 2     # posição central da faixa atual
        if lista_ordenada[meio][0] < alvo:
            # Elemento do meio é menor que o alvo: descarta a metade esquerda
            ini = meio + 1
        else:
            # Elemento do meio é >= alvo: o alvo (se existir) está aqui ou à esquerda
            fim = meio
    # Ao final, 'ini' aponta para a primeira posição com nome >= alvo.
    # Agora coleta os IDs de todos os itens consecutivos com nome igual ao alvo.
    ids = []
    while ini < len(lista_ordenada) and lista_ordenada[ini][0] == alvo:
        ids.append(lista_ordenada[ini][1])
        ini += 1
    return ids


def busca_linear_nome(dicionario: dict, termo: str) -> list:
    """Busca Linear por nome diretamente no dicionário (parcial, sem diferenciar maiúsculas)."""
    termo = termo.lower()
    # List comprehension: percorre todos os produtos e guarda o ID de cada um
    # cujo nome (em minúsculas) CONTÉM o termo digitado
    return [i for i, dados in dicionario.items() if termo in dados[0].lower()]


def imprimir_tabela(dicionario: dict, ids: list):
    # Imprime os produtos cujos IDs foram passados em 'ids', em formato de tabela.
    # Nos f-strings, ':>6' alinha à direita com 6 caracteres e ':<28' alinha à
    # esquerda com 28, mantendo as colunas organizadas.
    print(f"\n{'ID':>6} | {'Nome':<28} | {'Qtd':>6} | {'Preço':>13} | Importado")
    print("-" * 74)   # linha separadora do cabeçalho
    for i in ids:
        nome, qtd, preco, imp = dicionario[i]
        # nome[:28] corta nomes longos para não desalinhar a tabela
        print(f"{i:>6} | {nome[:28]:<28} | {qtd:>6} | {formatar_preco(preco):>13} | {'Sim' if imp else 'Não'}")
    print("-" * 74)


def buscar_produto(dicionario: dict):
    """Verifica a existência de produtos por ID ou por nome (linear e binária)."""
    print("\n=== BUSCAR PRODUTO ===")
    if not dicionario:
        print("O inventário está vazio.")
        return
    print("1 - Por ID")
    print("2 - Por nome, parcial (busca linear no dicionário)")
    print("3 - Por nome, exato (busca binária em lista ordenada)")
    modo = input("Escolha: ").strip()
    if modo == "1":
        # --- Busca por ID ---
        alvo = ler_inteiro("ID: ", minimo=1)
        if alvo is None:
            return
        if alvo in dicionario:  # ID é a chave: acesso direto
            print("Produto EXISTE no inventário.")
            imprimir_tabela(dicionario, [alvo])
        else:
            print("Produto NÃO existe no inventário.")
    elif modo == "2":
        # --- Busca linear por nome (aceita parte do nome) ---
        termo = input("Nome (ou parte dele): ").strip()
        if not termo:
            print("Erro: digite um termo de busca.")
            return
        achados = busca_linear_nome(dicionario, termo)
        if achados:
            print(f"{len(achados)} produto(s) encontrado(s) (busca linear).")
            imprimir_tabela(dicionario, achados)
        else:
            print("Produto NÃO existe no inventário.")
    elif modo == "3":
        # --- Busca binária por nome (nome exato) ---
        nome = input("Nome exato: ").strip()
        if not nome:
            print("Erro: digite um nome.")
            return
        # dicionário -> lista de (nome, id) -> ordena -> busca binária
        # Os nomes vão em minúsculas para a busca não diferenciar maiúsculas
        lista = [(dados[0].lower(), i) for i, dados in dicionario.items()]
        # Ordena pelo nome (primeiro item de cada tupla), pré-requisito da busca binária
        lista = ordenar(lista, chave=lambda t: t[0])
        achados = busca_binaria_nome(lista, nome)
        if achados:
            print(f"{len(achados)} produto(s) encontrado(s) (busca binária).")
            imprimir_tabela(dicionario, achados)
        else:
            print("Produto NÃO existe no inventário.")
    else:
        print("Opção inválida.")


def exibir_produtos_ordenados(dicionario: dict):
    """Exibe os produtos ordenados (padrão: por nome). Algoritmo escolhido automaticamente."""
    print("\n=== PRODUTOS ORDENADOS ===")
    if not dicionario:
        print("O inventário está vazio.")
        return
    print("Ordenar por: 1-Nome (padrão, ENTER)  2-ID  3-Quantidade  4-Preço")
    # 'or "1"': se o usuário só apertar ENTER (texto vazio), assume ordenar por nome
    criterio = input("Escolha: ").strip() or "1"
    # Dicionário que associa cada opção a uma função-chave de ordenação.
    # Cada lambda recebe um ID e devolve o valor usado na comparação.
    chaves = {
        "1": lambda i: dicionario[i][0].lower(),    # nome (sem diferenciar maiúsculas)
        "2": lambda i: i,                           # o próprio ID
        "3": lambda i: dicionario[i][1],            # quantidade em estoque
        "4": lambda i: dicionario[i][2],            # preço
    }
    if criterio not in chaves:
        print("Opção inválida.")
        return
    # Ordena a lista de IDs usando o critério escolhido
    ids = ordenar(list(dicionario), chaves[criterio])
    # Apenas informa ao usuário qual algoritmo foi usado (a mesma regra de ordenar())
    algoritmo = "Insertion Sort" if len(ids) <= LIMITE_SORT_SIMPLES else "Merge Sort"
    imprimir_tabela(dicionario, ids)
    print(f"{len(ids)} produto(s) | algoritmo escolhido automaticamente: {algoritmo}")


def exibir_estatisticas(dicionario: dict):
    """Exibe estatísticas gerais do estoque."""
    print("\n=== ESTATÍSTICAS DO ESTOQUE ===")
    if not dicionario:
        print("O inventário está vazio.")
        return
    # Soma de todas as unidades (d[1] = quantidade)
    total_unidades = sum(d[1] for d in dicionario.values())
    # Valor total do estoque: soma de (quantidade x preço) de cada produto
    valor_total = sum(d[1] * d[2] for d in dicionario.values())
    # Conta quantos produtos têm importado == True (d[3])
    importados = sum(1 for d in dicionario.values() if d[3])
    # max/min com 'key' devolvem o ID do produto com maior/menor valor no critério
    mais_caro = max(dicionario, key=lambda i: dicionario[i][2])        # maior preço
    mais_barato = min(dicionario, key=lambda i: dicionario[i][2])      # menor preço
    menor_estoque = min(dicionario, key=lambda i: dicionario[i][1])    # menor quantidade
    # Lista dos IDs de produtos com quantidade zero
    sem_estoque = [i for i, d in dicionario.items() if d[1] == 0]

    print(f"Produtos cadastrados : {len(dicionario)}")
    print(f"Unidades em estoque  : {total_unidades}")
    print(f"Valor total em estoque: {formatar_preco(valor_total)}")
    # Preço médio = soma dos preços / número de produtos
    print(f"Preço médio          : {formatar_preco(sum(d[2] for d in dicionario.values()) / len(dicionario))}")
    # Nacionais = total - importados
    print(f"Importados / Nacionais: {importados} / {len(dicionario) - importados}")
    print(f"Mais caro            : {dicionario[mais_caro][0]} ({formatar_preco(dicionario[mais_caro][2])})")
    print(f"Mais barato          : {dicionario[mais_barato][0]} ({formatar_preco(dicionario[mais_barato][2])})")
    print(f"Menor estoque        : {dicionario[menor_estoque][0]} ({dicionario[menor_estoque][1]} un.)")
    # Esta linha só aparece se existir pelo menos um produto zerado
    if sem_estoque:
        print("Sem estoque          : " + ", ".join(dicionario[i][0] for i in sem_estoque))

def salvar_e_encerrar(dicionario: dict):
    """Processamento em lote: cifra cada CAMPO e grava tudo no inventario.csv."""
    # "Lote" = todos os produtos são gravados de uma só vez, ao sair do programa
    # (e não a cada alteração feita no menu).
    try:
        # Modo "w" sobrescreve o arquivo com o estado atual do inventário
        with open(ARQUIVO_INVENTARIO, "w", encoding="utf-8") as f:
            # sorted() grava os produtos em ordem crescente de ID
            for id_prod in sorted(dicionario):
                nome, qtd, preco, importado = dicionario[id_prod]
                campos = [id_prod, nome, qtd, preco, importado]
                # str(True) -> "True"; o carregar_inventario compara com "true" em minúsculas
                # Cada campo é convertido para texto, cifrado e unido por ';'
                linha = ";".join(cifrar_cesar(str(c)) for c in campos)
                f.write(linha + "\n")
        print(f"\n[SUCESSO] {len(dicionario)} produto(s) cifrado(s) e salvo(s) em '{ARQUIVO_INVENTARIO}'.")
    except OSError as e:
        # OSError cobre problemas de disco/permissão ao gravar o arquivo
        print(f"\n[ERRO] Não foi possível salvar o inventário: {e}")


# ==============================================================================
# 3. MENU PRINCIPAL (TELA EXIBIDA APÓS O LOGIN)
# ==============================================================================

def menu_principal(dicionario_produtos: dict):
    """Exibe as opções do sistema após o login."""
    # Loop infinito: o menu reaparece após cada operação até o usuário escolher
    # a opção 8, que executa 'break' e encerra o loop.
    while True:
        print("\n" + "="*40)
        print("      SISTEMA DE GESTÃO DE INVENTÁRIO      ")
        print("="*40)
        print("1. Adicionar produto")
        print("2. Remover produto")
        print("3. Atualizar produto")
        print("4. Buscar / verificar existência (Nome ou ID)")
        print("5. Exibir todos os produtos (Ordenados)")
        print("6. Exibir estatísticas do estoque")
        print("7. Alterar Usuário/Senha de Login")
        print("8. Sair e Salvar (Processamento em Lote)")
        print("="*40)
        
        opcao = input("Escolha uma opção (1-8): ").strip()
        
        # Cada opção chama a função correspondente. O dicionário é passado como
        # argumento e modificado "por referência" (as mudanças persistem na memória).
        if opcao == '1':
            adicionar_produto(dicionario_produtos)
        elif opcao == '2':
            remover_produto(dicionario_produtos)
        elif opcao == '3':
            atualizar_produto(dicionario_produtos)
        elif opcao == '4':
            buscar_produto(dicionario_produtos)
        elif opcao == '5':
            exibir_produtos_ordenados(dicionario_produtos)
        elif opcao == '6':
            exibir_estatisticas(dicionario_produtos)
        elif opcao == '7':
            alterar_credenciais()
        elif opcao == '8':
            # Grava o inventário cifrado no arquivo e sai do loop (fim do programa)
            salvar_e_encerrar(dicionario_produtos)
            print("Programa encerrado com sucesso.")
            break
        else:
            print("Opção inválida! Tente novamente.")


# ==============================================================================
# 4. EXECUÇÃO PRINCIPAL
# ==============================================================================

# Este bloco só roda quando o arquivo é executado diretamente (python arquivo.py),
# e não quando ele é importado por outro programa.
if __name__ == "__main__":
    # Dicionário que guardará o inventário em memória: {id: [nome, qtd, preço, importado]}
    produtos = {}
    
    # Executa o fluxo de login
    # Guarda se é o primeiro acesso ANTES do login (que cria o login.txt)
    primeiro_acesso = (not os.path.exists(ARQUIVO_LOGIN)) or os.path.getsize(ARQUIVO_LOGIN) == 0
    # Os 'if' aninhados garantem a ordem: login -> carregar inventário -> menu.
    # Se qualquer etapa falhar (retornar False), o programa simplesmente termina.
    if realizar_login():
        # Se autenticado, tenta carregar o inventário
        if carregar_inventario(produtos, criar_se_ausente=primeiro_acesso):
            # Exibe o menu com as opções
            menu_principal(produtos)