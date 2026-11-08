# frozen_string_literal: true

# Google Workspace 로그인 시작(show)과 Google 리디렉션 처리(callback).
class GoogleWorkspaceSsoController < ApplicationController
  skip_before_action :authenticate_user!
  skip_authorization_check

  around_action :with_browser_locale

  def show
    return redirect_to root_path if signed_in?

    config = GoogleWorkspaceSso.sign_in_config

    return redirect_to_sign_in_with_error('not_configured') unless config

    state = SecureRandom.urlsafe_base64(32)
    nonce = SecureRandom.urlsafe_base64(32)
    code_verifier = SecureRandom.urlsafe_base64(64)

    session[GoogleWorkspaceSso::SESSION_KEY] = {
      'state' => state,
      'nonce' => nonce,
      'code_verifier' => code_verifier,
      'config_id' => config.id,
      'redir' => safe_redirect_path(params[:redir]),
      'created_at' => Time.current.to_i
    }

    redirect_to GoogleWorkspaceSso.authorize_url(config, redirect_uri: google_workspace_sso_callback_url,
                                                         state:, nonce:, code_verifier:),
                allow_other_host: true
  end

  def callback
    data = session.delete(GoogleWorkspaceSso::SESSION_KEY) || {}

    raise GoogleWorkspaceSso::Error, 'access_denied' if params[:error].present?
    raise GoogleWorkspaceSso::Error, 'invalid_state' unless valid_state?(data)

    config = EncryptedConfig.find_by(id: data['config_id'], key: GoogleWorkspaceSso::CONFIG_KEY)

    raise GoogleWorkspaceSso::Error, 'not_configured' unless GoogleWorkspaceSso.configured?(config)

    claims = GoogleWorkspaceSso.fetch_id_token_claims(config, code: params[:code].to_s,
                                                              redirect_uri: google_workspace_sso_callback_url,
                                                              code_verifier: data['code_verifier'].to_s,
                                                              nonce: data['nonce'].to_s)

    user = find_user(config, claims)

    sign_in(:user, user)

    redirect_to data['redir'].presence || after_sign_in_path_for(user)
  rescue GoogleWorkspaceSso::Error => e
    Rails.logger.warn("Google Workspace SSO sign in failed: #{e.message}")

    redirect_to_sign_in_with_error(e.message)
  end

  private

  def redirect_to_sign_in_with_error(error_key)
    redirect_to new_user_session_path, alert: I18n.t("google_workspace_sso.errors.#{error_key}")
  end

  def valid_state?(data)
    data['state'].present? &&
      params[:state].present? &&
      ActiveSupport::SecurityUtils.secure_compare(params[:state].to_s, data['state'].to_s) &&
      data['created_at'].to_i > GoogleWorkspaceSso::STATE_TTL.ago.to_i
  end

  # 사용자를 자동 생성하지 않는다. 설정 > 사용자에서 미리 추가된 사용자만 로그인할 수 있다.
  def find_user(config, claims)
    user = User.find_by(email: claims['email'].to_s.downcase)

    raise GoogleWorkspaceSso::Error, 'user_not_found' if user.nil? || user.account_id != config.account_id
    raise GoogleWorkspaceSso::Error, 'user_inactive' unless user.active_for_authentication?

    user
  end

  # 외부 사이트로의 리디렉션(Open Redirect)을 막기 위해 같은 사이트의 경로만 허용한다.
  def safe_redirect_path(value)
    value = value.to_s

    return if value.blank?
    return unless value.start_with?('/')
    return if value.start_with?('//') || value.include?('\\')

    value
  end
end
