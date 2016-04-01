# HTTP Header Client (com sessão)

Exemplo de cliente utilizando [Httpful](https://github.com/nategood/httpful)

```php
use RB\Sphinx\Hmac\HMAC;
use RB\Sphinx\Hmac\Algorithm\HMACv0;
use RB\Sphinx\Hmac\Hash\PHPHash;
use RB\Sphinx\Hmac\Key\StaticKey;
use RB\Sphinx\Hmac\Nonce\DummyNonce;
use RB\Sphinx\Hmac\Exception\HMACException;

use Httpful\Request;
use RB\Sphinx\Hmac\HMACSession;
use RB\Sphinx\Hmac\Hash\DummyHash;

/**
 * EXEMPLO HEADER (COM SESSÃO)
 */


/**
 * Implementação do protocolo HMAC HEADER AUTHENTICATION (v1)
 */
class HmacHttpClient {
	const HEADER_NAME = 'HMAC-Authentication';
	const HEADER_NAME_SESSION = 'HMAC-Authentication-Session';

	public $hmac;
	
	private $session = false;
	
	private $cookies = null;

	public function __construct($secret) {
		/**
		 * Configurar HMAC (observar configuração HMAC do servidor)
		 */
		$this->hmac = new HMACSession( new HMACv0(), new PHPHash('sha256'), new StaticKey( $secret ), new DummyNonce(), new DummyNonce() );
		$this->hmac->setNonceValue('meuNonce');
		$this->hmac->setKeyId( 'APPid123' );
	}

	/**
	 * Acrescentar Header de autenticação HMAC à requisição HTTP
	 * @param Request $requestObj
	 */
	public function sign(Request $requestObj) {
		
		/**
		 * Antes de enviar a requisição, iniciar a sessão
		 */
		if( !$this->session && !$this->startSession($requestObj) ) {
			return false;
		}
		
		/**
		 * Dados a assinar (versão 1 do protocolo)
		 */
		$assinarDados =
			$requestObj->method 	                    // método
				. $requestObj->uri                      // URI
				. $requestObj->serialized_payload;      // content

		/**
		 * Assinatura HMAC
		 */
		$assinaturaHmac = $this->hmac->getHmac( $assinarDados, HMACSession::SESSION_MESSAGE );

		/**
		 * Header de autenticação (protocolo versão 1, com sessão)
		*/
		$headerAuth = '1'                           // versão do protocolo
			. ':' . $assinaturaHmac;                // HMAC Hash

		$requestObj->addHeader(self::HEADER_NAME, $headerAuth);
		
		/**
		 * Adicionar cookies da sessão
		 */
		if( $this->cookies !== null )
			$requestObj->addHeader('Cookie', $this->cookies);
	}

	/**
	 * Verificar assinatura HMAC
	 * @param unknown $response
	 * @return boolean
	 */
	public function verify($response) {
		/**
		 * Recuperar header com assinatura HMAC
		 */
		$headers = $response->headers->toArray();

		if( !array_key_exists(strtolower(self::HEADER_NAME), $headers) )
			return false;

		$headerData = explode(':', $headers[strtolower(self::HEADER_NAME)]);
		if( count($headerData) != 2 )
			return false;

		$versao = $headerData[0];
		$assinatura = $headerData[1];

		/**
		 * Verificar versão do protocolo
		*/
		if( $versao != '1' )
			return false;

		/**
		 * Verificar assinatura
		 */
		try {
			$this->hmac->validate( $response->raw_body, $assinatura);
			$this->hmac->nextMessage(); // Incrementar contagem na sessão após validar resposta
		} catch (HMACException $exception) {
			return false;
		}

		return true;
	}
	
	/**
	 * INICIAR SESSÃO HMAC ANTES DE ENVIAR MENSAGENS
	 * @param Request $requestObj
	 */
	public function startSession(Request $requestObj) {
		
		/**
		 * Requisitar início de sessão
		 */
		
		// Utilizar mesmo HMAC
		$hmac = $this->hmac;
		
		// Mesma URI da requisição original
		$sessionRequest = Request::get ( $requestObj->uri );
		
		// HEADER de início de sessão
		$sessionRequest->addHeader(self::HEADER_NAME_SESSION, 'Start');
		
		// Acrescentar HEADER de autenticação HMAC
		$sessionRequest->beforeSend(
			function ($sessionRequestObj) use ($hmac) {
				/**
				 * Início de sessão com método POST assina apenas a URI pois não há corpo na requisição
				 */
				$assinarDados =
					$sessionRequestObj->method              // método
					. $sessionRequestObj->uri;              // URI
				$assinaturaHmac = $hmac->getHmac( $assinarDados, HMACSession::SESSION_REQUEST );
	
				/**
				 * Header de autenticação é montado
				*/
				$headerAuth = '1'                           // versão do protocolo
					. ':' . $hmac->getKeyId()               // ID da chave/aplicação/cliente
					. ':' . $hmac->getNonceValue()          // nonce
					. ':' . $assinaturaHmac;                // HMAC Hash
	
				$sessionRequestObj->addHeader(self::HEADER_NAME, $headerAuth);
			}
		);
		
		// Requisitar início de sessão
		$response = $sessionRequest->send();
		
		/**
		 * Verificar resposta de início de sessão
		 */
		$headers = $response->headers->toArray();
		
		if( !array_key_exists(strtolower(self::HEADER_NAME), $headers) )
			return false;
		
		$headerData = explode(':', $headers[strtolower(self::HEADER_NAME)]);
		if( count($headerData) != 3 )
			return false;
		
		if( array_key_exists('set-cookie', $headers) )
			$this->cookies = $headers['set-cookie'];
		
		$versao = $headerData[0];
		$nonce2 = $headerData[1];
		$assinatura = $headerData[2];
		
		/**
		 * Verificar versão do protocolo
		*/
		if( $versao != '1' )
			return false;
		
		/**
		 * Informar Nonce2 enviado pelo servidor
		 */
		$this->hmac->setNonce2Value($nonce2);
		
		/**
		 * Verificar assinatura (apenas do NONCE2)
		 */
		try {
			$this->hmac->validate( $nonce2, $assinatura, HMACSession::SESSION_RESPONSE);
		} catch (HMACException $exception) {
			return false;
		}
		$this->hmac->startSession();
		$this->session = true;
		
		return true;
		
	}
}

/**
 * Iniciar HMAC
 */
$hmac = new HmacHttpClient('[PRE-SHARED KEY]');


/**
 * Enviar várias mensagens na mesma sessão (basta usar o mesmo objeto HMAC)
 */
for( $contador = 1; $contador <= 4; $contador++ ) {

	echo '<hr>Mensagem ', $contador, ': ';
	
	/**
	 * Criar requisição
	*/
	$uri = "http://hmac-teste1.localdomain/application/api/api2";
	$request = Request::get ( $uri );
	
	/**
	 * Definir método
	*/
	$request->method('POST');
	
	/**
	 * Assinar requisição (mesmo objeto HMAC para todas as requisições)
	 */
	$request->beforeSend(
			function ($requestObj) use ($hmac) {
				$hmac->sign($requestObj);
			}
	);
	
	/**
	 * Definir corpo da requisição
	*/
	$request->body( json_encode(array('campo'=>'valor','mensagem'=>$contador)) );
	
	/**
	 * Enviar requisição ao servidor
	*/
	$response = $request->send();
	
	/**
	 * Verificar resposta
	*/
	switch ( $response->code ) {
		case 200:
			echo '<strong style="color: green;">SUCESSO!!!</strong>', PHP_EOL, PHP_EOL;
			break;
		case 401:
			echo '<strong style="color: red;">Erro de autenticação HMAC</strong>', PHP_EOL, PHP_EOL;
			break;
		default:
			echo '<strong style="color: red;">Erro ', $response->code, '</strong>', PHP_EOL, PHP_EOL;
			break;
	}
	
	/**
	 * Verificar assinatura HMAC da resposta
	 */
	if( $response->code == 200 ) {
		if( $hmac->verify( $response ) ) {
			echo '<strong style="color: green;">Assinatura HMAC da resposta é válida</strong>', PHP_EOL, PHP_EOL;
		} else {
			echo '<strong style="color: red;">Erro na assinatura HMAC da resposta</strong>', PHP_EOL, PHP_EOL;
		}
	}
	
	/**
	 * Requisição
	 */
	echo '<strong>Requisição:</strong>', PHP_EOL;
	echo $response->request->method, ' ', $response->request->uri, PHP_EOL;
	print_r ( $response->request->serialized_payload );
	echo PHP_EOL, PHP_EOL;
	
	
	/**
	 * Headers da requisição
	 */
	echo '<strong>Headers da Requisição:</strong>', PHP_EOL;
	print_r ( $response->request->headers );
	echo PHP_EOL;
	
	/**
	 * Resposta do servidor
	 */
	echo '<strong>Resposta:</strong>', PHP_EOL;
	print_r ( $response->body );
	echo PHP_EOL;
	
	/**
	 * Headers da resposta
	 */
	echo '<strong>Headers da Resposta:</strong>', PHP_EOL;
	print_r ( $response->headers->toArray() );
	echo PHP_EOL;
}
```