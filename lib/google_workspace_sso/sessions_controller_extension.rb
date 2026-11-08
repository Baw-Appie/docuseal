# frozen_string_literal: true

module GoogleWorkspaceSso
  # SessionsController 에 prepend 되어 비밀번호 로그인을 차단한다.
  # (연결: config/initializers/google_workspace_sso.rb)
  module SessionsControllerExtension
    extend ActiveSupport::Concern

    prepended do
      # 반드시 콜백 체인의 맨 앞에서 실행되어야 한다.
      # Devise 의 allow_params_authentication! 이후에는 ApplicationController 콜백
      # (with_locale, maybe_redirect_to_setup 등)이 current_user / signed_in? 을 호출하면서
      # 요청 파라미터의 비밀번호로 인증을 먼저 끝내 버리므로, create 액션에서 막으면 늦다.
      prepend_before_action :block_password_sign_in_if_google_workspace_sso_forced, only: :create
    end

    def new
      return super unless GoogleWorkspaceSso.sign_in_page_password_disabled?

      render 'google_workspace_sso/sessions/new'
    end

    private

    def block_password_sign_in_if_google_workspace_sso_forced
      email = params.dig(:user, :email).to_s.downcase.strip

      return if email.blank?

      user = User.find_by(email:)

      return unless user && GoogleWorkspaceSso.password_login_disabled?(user.account)

      message = with_browser_locale { I18n.t('google_workspace_sso.password_login_disabled') }

      respond_to do |format|
        format.html { redirect_to new_user_session_path, alert: message }
        format.json { render json: { error: message }, status: :unprocessable_content }
      end
    end
  end
end
