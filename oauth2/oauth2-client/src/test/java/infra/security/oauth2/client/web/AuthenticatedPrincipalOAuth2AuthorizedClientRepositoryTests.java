/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.oauth2.client.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientService;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link AuthenticatedPrincipalOAuth2AuthorizedClientRepository}.
 *
 * @author Joe Grandja
 */
public class AuthenticatedPrincipalOAuth2AuthorizedClientRepositoryTests {

  private String registrationId = "registrationId";

  private String principalName = "principalName";

  private OAuth2AuthorizedClientService authorizedClientService;

  private OAuth2AuthorizedClientRepository anonymousAuthorizedClientRepository;

  private AuthenticatedPrincipalOAuth2AuthorizedClientRepository authorizedClientRepository;

  private MockRequest request;

  private MockResponse response;

  private MockServerHttpExchange context;

  @BeforeEach
  public void setup() {
    this.authorizedClientService = mock(OAuth2AuthorizedClientService.class);
    this.anonymousAuthorizedClientRepository = mock(OAuth2AuthorizedClientRepository.class);
    this.authorizedClientRepository = new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(
            this.authorizedClientService);
    this.authorizedClientRepository
            .setAnonymousAuthorizedClientRepository(this.anonymousAuthorizedClientRepository);
    this.request = new MockRequest();
    this.response = new MockResponse();

    context = new MockServerHttpExchange(request, response);
  }

  @Test
  public void constructorWhenAuthorizedClientServiceIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(null));
  }

  @Test
  public void setAuthorizedClientRepositoryWhenAuthorizedClientRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizedClientRepository.setAnonymousAuthorizedClientRepository(null));
  }

  @Test
  public void loadAuthorizedClientWhenAuthenticatedPrincipalThenLoadFromService() {
    Authentication authentication = this.createAuthenticatedPrincipal();
    this.authorizedClientRepository.loadAuthorizedClient(this.registrationId, authentication, context);
    verify(this.authorizedClientService).loadAuthorizedClient(this.registrationId, this.principalName);
  }

  @Test
  public void loadAuthorizedClientWhenAnonymousPrincipalThenLoadFromAnonymousRepository() {
    Authentication authentication = this.createAnonymousPrincipal();
    this.authorizedClientRepository.loadAuthorizedClient(this.registrationId, authentication, context);
    verify(this.anonymousAuthorizedClientRepository).loadAuthorizedClient(this.registrationId, authentication, context);
  }

  @Test
  public void saveAuthorizedClientWhenAuthenticatedPrincipalThenSaveToService() {
    Authentication authentication = this.createAuthenticatedPrincipal();
    OAuth2AuthorizedClient authorizedClient = mock(OAuth2AuthorizedClient.class);
    this.authorizedClientRepository.saveAuthorizedClient(authorizedClient, authentication, context);
    verify(this.authorizedClientService).saveAuthorizedClient(authorizedClient, authentication);
  }

  @Test
  public void saveAuthorizedClientWhenAnonymousPrincipalThenSaveToAnonymousRepository() {
    Authentication authentication = this.createAnonymousPrincipal();
    OAuth2AuthorizedClient authorizedClient = mock(OAuth2AuthorizedClient.class);
    this.authorizedClientRepository.saveAuthorizedClient(authorizedClient, authentication, context);
    verify(this.anonymousAuthorizedClientRepository).saveAuthorizedClient(authorizedClient, authentication,
            context);
  }

  @Test
  public void removeAuthorizedClientWhenAuthenticatedPrincipalThenRemoveFromService() {
    Authentication authentication = this.createAuthenticatedPrincipal();
    this.authorizedClientRepository.removeAuthorizedClient(this.registrationId, authentication, context);
    verify(this.authorizedClientService).removeAuthorizedClient(this.registrationId, this.principalName);
  }

  @Test
  public void removeAuthorizedClientWhenAnonymousPrincipalThenRemoveFromAnonymousRepository() {
    Authentication authentication = this.createAnonymousPrincipal();
    this.authorizedClientRepository.removeAuthorizedClient(this.registrationId, authentication, context);
    verify(this.anonymousAuthorizedClientRepository).removeAuthorizedClient(this.registrationId, authentication, context);
  }

  private Authentication createAuthenticatedPrincipal() {
    TestingAuthenticationToken authentication = new TestingAuthenticationToken(this.principalName, "password");
    authentication.setAuthenticated(true);
    return authentication;
  }

  private Authentication createAnonymousPrincipal() {
    return new AnonymousAuthenticationToken("key-1234", "anonymousUser",
            AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
  }

}
