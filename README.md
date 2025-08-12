# arxsentinel-proxy

Introdução
O ArxSentinel é um proxy de navegação inteligente e seguro, projetado para oferecer uma experiência de navegação limpa, rápida e privada. O projeto funciona como um sistema de duas partes — um servidor robusto e um script de cliente avançado — que trabalham em conjunto para filtrar anúncios, rastreadores e conteúdo malicioso, garantindo que o usuário tenha total controle sobre o conteúdo que acessa.
Você pode conferir a implantação mais recente do projeto em: https://arxsentinel-proxy.onrender.com/
Como Funciona
O ArxSentinel utiliza uma arquitetura de cliente-servidor para garantir uma proteção abrangente.
1. Servidor (Node.js/Express)
O servidor atua como o intermediário entre o seu navegador e a internet. Ele faz o seguinte:
 * Busca o Conteúdo: Recebe uma requisição, busca o conteúdo HTML da URL desejada.
 * Sanitização Inicial: Processa o HTML antes de enviá-lo ao navegador, removendo scripts e elementos de anúncios óbvios.
 * Reescrita de Links: Reescreve todos os links internos (<a>, <img>, etc.) para que eles apontem de volta para o próprio proxy, garantindo que a navegação subsequente também passe pelo sistema.
2. Cliente (ArxCortex.js)
O script ArxCortex.js é injetado na página pelo servidor e assume o controle no navegador do cliente. Ele foi desenvolvido para lidar com os desafios da web moderna, como:
 * Proteção Dinâmica: Usa um MutationObserver para monitorar a página em tempo real e bloquear anúncios ou scripts que são injetados após o carregamento inicial.
 * Interceptação Total: Sobrescreve funções nativas do navegador (window.open, fetch, XMLHttpRequest, etc.) para garantir que qualquer tentativa de navegação, redirecionamento ou requisição de rede passe obrigatoriamente pelo proxy.
 * Evasão de Anti-Adblockers: Modifica as propriedades dos elementos (como offsetHeight e offsetWidth) para enganar scripts que tentam detectar bloqueadores de anúncios.
Funcionalidades Principais
 * Bloqueio de Anúncios Inteligente: Utiliza um sistema de pontuação heurística para identificar e remover elementos que são anúncios ou rastreadores, oferecendo uma navegação mais limpa.
 * Segurança Avançada: Protege o servidor com helmet e rate-limit, e filtra conteúdo malicioso no cliente para prevenir ataques como injeção de código (XSS).
 * Navegação Sem Interrupções: Garante que todos os links, redirecionamentos e pop-ups sejam roteados pelo proxy, resolvendo o problema de "sair da proteção".
 * Melhora da Experiência do Usuário: Lida com o carregamento de imagens com lazy-loading e tenta aceitar automaticamente botões de "cookies", melhorando a usabilidade.
 * Arquitetura Extensível: O projeto é modular e pode ser facilmente adaptado ou expandido para novas funcionalidades.
Tecnologias Utilizadas
 * Servidor: Node.js, Express.js, axios, JSDOM, NodeCache, helmet, express-rate-limit.
 * Cliente: JavaScript puro (ES6+).
Como Usar
O código-fonte completo está disponível no GitHub: https://github.com/zmdsec/arxsentinel-proxy
Pré-requisitos
 * Node.js (versão 14 ou superior)
 * npm
Instalação e Configuração
 * Clone o repositório:
   git clone https://github.com/zmdsec/arxsentinel-proxy.git
cd arxsentinel-proxy

 * Instale as dependências:
   npm install

 * Inicie o servidor:
   node app.js

   O servidor estará rodando em http://localhost:3000.
 * Use o proxy acessando a seguinte URL:
   http://localhost:3000/proxy?url=SUA_URL_AQUI
   Exemplo: http://localhost:3000/proxy?url=https://www.g1.globo.com
Contribuições
Contribuições são sempre bem-vindas! Se você encontrar um bug ou tiver uma ideia de melhoria, sinta-se à vontade para abrir uma issue ou enviar um pull request.
Licença
Este projeto está licenciado sob a Licença MIT.