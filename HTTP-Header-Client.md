# HTTP Header Client (sem sessão)

Exemplo de cliente utilizando [Httpful](https://github.com/nategood/httpful)

```php
use RB\Sphinx\Hmac\HMAC;
use RB\Sphinx\Hmac\Algorithm\HMACv0;
use RB\Sphinx\Hmac\Hash\PHPHash;
use RB\Sphinx\Hmac\Key\StaticKey;
use RB\Sphinx\Hmac\Nonce\DummyNonce;
use RB\Sphinx\Hmac\Exception\HMACException;

use Httpful\Request;

/**
 * EXEMPLO HEADER (SEM SESSÃO)
 */


/**
 * Implementação do protocolo HMAC HEADER AUTHENTICATION (v1)
 */
class HmacHttpClient {
	const HEADER_NAME = 'HMAC-Authentication';
	
	public $hmac;
	
	public function __construct($secret) {
		/**
		 * Configurar HMAC (observar configuração HMAC do servidor)
		 */
		$this->hmac = new HMAC( new HMACv0(), new PHPHash('sha256'), new StaticKey( $secret ), new DummyNonce() );
		$this->hmac->setNonceValue('meuNonce');
		$this->hmac->setKeyId( 'APPid123' );
	}
	
	/**
	 * Acrescentar Header de autenticação HMAC à requisição HTTP
	 * @param Request $requestObj
	 */
	public function sign(Request $requestObj) {
		/**
		 * Dados a assinar (versão 1 do protocolo)
		 */
		$assinarDados =
			$requestObj->method						// método
			. $requestObj->uri						// URI
			. $requestObj->serialized_payload;		// content
		
		/**
		 * Assinatura HMAC
		 */
		$assinaturaHmac = $this->hmac->getHmac( $assinarDados );
		
		/**
		 * Header de autenticação (protocolo versão 1)
		*/
		$headerAuth = '1'							// versão do protocolo
			. ':' . $this->hmac->getKeyId()			// ID da chave/aplicação/cliente
			. ':' . $this->hmac->getNonceValue()	// nonce
			. ':' . $assinaturaHmac;				// HMAC Hash
		
		$requestObj->addHeader(self::HEADER_NAME, $headerAuth);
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
		} catch (HMACException $exception) {
			return false;
		}
		
		return true;
	}
}

/**
 * Iniciar HMAC
 */
$hmac = new HmacHttpClient('[PRE-SHARED KEY]');
			
/**
 * Criar requisição
 */
$uri = "http://hmac-teste1.localdomain/application/api/api1";
$request = Request::get ( $uri );

/**
 * Definir método
 */
$request->method('POST');

/**
 * Definir corpo da requisição
 */
$request->body( json_encode(array('campo'=>'valor')) );

/**
 * Assinar requisição
 */
$request->beforeSend(
	function ($requestObj) use ($hmac) {
		$hmac->sign($requestObj);
	}
);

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
```