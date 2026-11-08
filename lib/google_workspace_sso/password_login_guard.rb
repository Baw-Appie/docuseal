# frozen_string_literal: true

module GoogleWorkspaceSso
  # PasswordsController, InvitationsController 에 include 되어
  # 비밀번호 로그인이 차단된 계정의 비밀번호 재설정/초대 수락(비밀번호 설정 후 자동 로그인)을 막는다.
  # (연결: config/initializers/google_workspace_sso.rb)
  module PasswordLoginGuard
    extend ActiveSupport::Concern

    included do
      before_action :redirect_if_google_workspace_sso_forced, only: %i[create edit update]
    end

    private

    def redirect_if_google_workspace_sso_forced
      user = google_workspace_sso_target_user

      return unless user && GoogleWorkspaceSso.password_login_disabled?(user.account)

      redirect_to new_user_session_path, alert: I18n.t('google_workspace_sso.password_login_disabled')
    end

    def google_workspace_sso_target_user
      if action_name == 'create'
        email = params.dig(:user, :email).to_s.downcase.strip

        User.find_by(email:) if email.present?
      else
        token = action_name == 'edit' ? params[:reset_password_token] : params.dig(:user, :reset_password_token)

        User.with_reset_password_token(token.to_s) if token.present?
      end
    end
  end
end
