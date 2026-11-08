# frozen_string_literal: true

# 설정 > Google Workspace 페이지. OAuth 클라이언트 정보와 허용 도메인을 관리한다.
class GoogleWorkspaceSsoSettingsController < ApplicationController
  before_action :ensure_not_impersonated
  before_action :load_encrypted_config
  authorize_resource :encrypted_config, parent: false

  def show; end

  def update
    value = build_value

    error = validation_error(value)

    if error
      flash.now[:alert] = error

      return render :show, status: :unprocessable_content
    end

    @encrypted_config.update!(value:)

    redirect_to settings_google_workspace_sso_path, notice: I18n.t('changes_have_been_saved')
  end

  def destroy
    AccountConfig.where(account: current_account, key: AccountConfig::FORCE_SSO_AUTH_KEY).destroy_all

    @encrypted_config.destroy! if @encrypted_config.persisted?

    redirect_to settings_google_workspace_sso_path, notice: I18n.t('google_workspace_sso.settings_removed')
  end

  private

  def ensure_not_impersonated
    raise CanCan::AccessDenied if true_user != current_user
  end

  def load_encrypted_config
    @encrypted_config =
      EncryptedConfig.find_or_initialize_by(account: current_account, key: GoogleWorkspaceSso::CONFIG_KEY)
  end

  def build_value
    attrs = params.require(:encrypted_config).permit(value: %i[client_id client_secret allowed_domains])[:value] || {}

    value = (@encrypted_config.value || {}).merge(
      'client_id' => attrs[:client_id].to_s.strip,
      'allowed_domains' => GoogleWorkspaceSso.parse_domains(attrs[:allowed_domains])
    )

    # 비밀번호 입력란을 비워 두면 기존 Client Secret 을 유지한다.
    value['client_secret'] = attrs[:client_secret].to_s.strip if attrs[:client_secret].present?

    value
  end

  def validation_error(value)
    if value['client_id'].blank? || value['client_secret'].blank?
      return I18n.t('google_workspace_sso.client_credentials_required')
    end

    return I18n.t('google_workspace_sso.allowed_domains_required') if value['allowed_domains'].blank?

    invalid = GoogleWorkspaceSso.invalid_domains(value['allowed_domains'])

    return if invalid.empty?

    I18n.t('google_workspace_sso.invalid_domains', domains: invalid.join(', '))
  end
end
