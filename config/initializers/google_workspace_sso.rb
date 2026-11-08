# frozen_string_literal: true

# Google Workspace SSO (이 포크 전용 기능, lib/google_workspace_sso.rb 참고)
#
# 업스트림 병합 시 충돌을 피하기 위해 config/routes.rb 와 기존 컨트롤러를 직접 수정하지 않고,
# 업스트림이 제공하는 :routes 로드 훅과 to_prepare 를 통해 기능을 연결한다.

ActiveSupport.on_load(:routes) do
  get 'auth/google_workspace' => 'google_workspace_sso#show', as: :google_workspace_sso
  get 'auth/google_workspace/callback' => 'google_workspace_sso#callback', as: :google_workspace_sso_callback

  unless Docuseal.multitenant?
    scope '/settings', as: :settings do
      resource :google_workspace_sso, only: %i[show update destroy],
                                      path: 'google_workspace_sso',
                                      controller: 'google_workspace_sso_settings'
    end
  end
end

# 개발 환경에서 코드가 다시 로드될 때마다 새 클래스에 확장을 다시 연결한다.
Rails.application.config.to_prepare do
  SessionsController.prepend(GoogleWorkspaceSso::SessionsControllerExtension)
  PasswordsController.include(GoogleWorkspaceSso::PasswordLoginGuard)
  InvitationsController.include(GoogleWorkspaceSso::PasswordLoginGuard)
end
