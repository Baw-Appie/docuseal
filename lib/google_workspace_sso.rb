# frozen_string_literal: true

# Gemfile 에서 jwt 는 require: false 이므로 다른 gem 의 로드 순서에 의존하지 않도록 직접 불러온다.
require 'jwt'

# Google Workspace(OpenID Connect) 로그인과 이메일/비밀번호 로그인 차단 기능.
#
# 이 포크 전용 기능이다. 업스트림(DocuSeal) 병합 시 충돌을 줄이기 위해
# 기존 파일은 거의 수정하지 않고 config/initializers/google_workspace_sso.rb 에서
# 라우트와 컨트롤러 확장을 연결한다.
#
# 설정은 계정별 EncryptedConfig(key: google_workspace_sso)에 저장되고,
# 비밀번호 로그인 차단 여부는 기존 AccountConfig::FORCE_SSO_AUTH_KEY 값을 사용한다.
module GoogleWorkspaceSso
  CONFIG_KEY = 'google_workspace_sso'
  SESSION_KEY = 'google_workspace_sso'

  AUTHORIZE_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
  TOKEN_URL = 'https://oauth2.googleapis.com/token'
  ISSUERS = %w[https://accounts.google.com accounts.google.com].freeze
  SCOPE = 'openid email profile'

  DOMAIN_REGEXP = /\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\z/

  STATE_TTL = 10.minutes

  # Google 설정이 잘못되어 모든 사용자가 로그인할 수 없게 된 경우를 위한 비상 스위치.
  # 서버 환경 변수로 true 를 지정하면 비밀번호 로그인 차단이 일시적으로 해제된다.
  ALLOW_PASSWORD_LOGIN_ENV = 'GOOGLE_WORKSPACE_SSO_ALLOW_PASSWORD_LOGIN'

  # message 에는 config/locales/google_workspace_sso.yml 의 errors 하위 키를 담는다.
  class Error < StandardError; end

  module_function

  def available?
    !Docuseal.multitenant?
  end

  def config_for(account)
    return if !available? || account.nil?

    EncryptedConfig.find_by(account:, key: CONFIG_KEY)
  end

  # 로그인 화면에서 사용할 설정. 단일 테넌트(온프레미스) 운영을 전제로,
  # 설정이 완료된 가장 오래된 계정의 설정을 사용한다.
  def sign_in_config
    return unless available?

    EncryptedConfig.where(key: CONFIG_KEY).order(:id).to_a.find { |config| configured?(config) }
  end

  def configured?(config)
    value = config&.value

    return false unless value.is_a?(Hash)

    value['client_id'].present? && value['client_secret'].present? && allowed_domains(config).present?
  end

  def allowed_domains(config)
    parse_domains(config&.value&.dig('allowed_domains'))
  end

  def parse_domains(value)
    Array.wrap(value).join(',').split(/[\s,]+/).map { |domain| domain.strip.downcase.delete_prefix('@') }
         .compact_blank.uniq
  end

  def invalid_domains(domains)
    domains.grep_v(DOMAIN_REGEXP)
  end

  def password_login_disabled?(account)
    return false if account.nil?
    return false if ENV[ALLOW_PASSWORD_LOGIN_ENV] == 'true'

    AccountConfig.exists?(account:, key: AccountConfig::FORCE_SSO_AUTH_KEY, value: true) &&
      configured?(config_for(account))
  end

  def sign_in_page_password_disabled?
    config = sign_in_config

    config.present? && password_login_disabled?(config.account)
  end

  def authorize_url(config, redirect_uri:, state:, nonce:, code_verifier:)
    domains = allowed_domains(config)

    query = {
      client_id: config.value['client_id'],
      redirect_uri:,
      response_type: 'code',
      scope: SCOPE,
      state:,
      nonce:,
      code_challenge: Base64.urlsafe_encode64(Digest::SHA256.digest(code_verifier), padding: false),
      code_challenge_method: 'S256',
      prompt: 'select_account',
      # hd 파라미터는 Google 계정 선택 화면의 힌트일 뿐이므로 실제 검증은 ID 토큰의 hd 클레임으로 한다.
      hd: domains.one? ? domains.first : '*'
    }

    "#{AUTHORIZE_URL}?#{query.to_query}"
  end

  # Authorization Code 를 토큰 엔드포인트에서 교환하고 검증된 ID 토큰 클레임을 반환한다.
  def fetch_id_token_claims(config, code:, redirect_uri:, code_verifier:, nonce:)
    id_token = request_id_token(config, code:, redirect_uri:, code_verifier:)

    # 토큰 엔드포인트와 TLS 로 직접 통신해 받은 ID 토큰이므로 서명 검증 대신 TLS 서버 검증을
    # 사용할 수 있다(OpenID Connect Core 1.0, 3.1.3.7). 나머지 클레임은 아래에서 검증한다.
    claims, = JWT.decode(id_token, nil, false)

    validate_claims!(config, claims, nonce:)

    claims
  rescue JWT::DecodeError
    raise Error, 'invalid_token'
  end

  def request_id_token(config, code:, redirect_uri:, code_verifier:)
    connection = Faraday.new(request: { open_timeout: 5, timeout: 10 })

    response = connection.post(
      TOKEN_URL,
      URI.encode_www_form(
        code:,
        client_id: config.value['client_id'],
        client_secret: config.value['client_secret'],
        redirect_uri:,
        grant_type: 'authorization_code',
        code_verifier:
      ),
      'Content-Type' => 'application/x-www-form-urlencoded'
    )

    unless response.success?
      Rails.logger.warn("Google Workspace SSO token request failed: #{response.status} #{response.body}")

      raise Error, 'token_request_failed'
    end

    JSON.parse(response.body)['id_token'].presence || raise(Error, 'invalid_token')
  rescue Faraday::Error, JSON::ParserError => e
    Rails.logger.warn("Google Workspace SSO token request failed: #{e.class}: #{e.message}")

    raise Error, 'token_request_failed'
  end

  def validate_claims!(config, claims, nonce:)
    raise Error, 'invalid_token' unless ISSUERS.include?(claims['iss'])
    raise Error, 'invalid_token' unless Array.wrap(claims['aud']).include?(config.value['client_id'])
    raise Error, 'invalid_token' if claims['exp'].to_i <= Time.current.to_i
    raise Error, 'invalid_token' unless ActiveSupport::SecurityUtils.secure_compare(claims['nonce'].to_s, nonce.to_s)
    raise Error, 'email_not_verified' unless claims['email_verified'].to_s == 'true'
    raise Error, 'email_not_verified' if claims['email'].blank?

    # hd 클레임은 Google Workspace 계정에만 존재한다. 개인 Gmail 계정은 여기서 거부된다.
    raise Error, 'domain_not_allowed' unless allowed_domains(config).include?(claims['hd'].to_s.downcase)

    true
  end
end
