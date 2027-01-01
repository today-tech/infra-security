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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.access;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpMethod;
import infra.security.authentication.TestAuthentication;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpContextTransformer;
import infra.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class AuthorizationManagerWebInvocationPrivilegeEvaluatorTests {

  @InjectMocks
  private AuthorizationManagerWebInvocationPrivilegeEvaluator privilegeEvaluator;

  @Mock
  private AuthorizationManager<ServerHttpExchange> authorizationManager;

  @Mock
  private HttpContextTransformer requestTransformer;

  @Test
  void constructorWhenAuthorizationManagerNullThenIllegalArgument() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new AuthorizationManagerWebInvocationPrivilegeEvaluator(null))
            .withMessage("authorizationManager is required");
  }

  @Test
  void isAllowedWhenAuthorizationManagerAllowsThenAllowedTrue() {
    given(this.authorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(true));
    boolean allowed = this.privilegeEvaluator.isAllowed("/test", TestAuthentication.authenticatedUser());
    assertThat(allowed).isTrue();
    verify(this.authorizationManager).authorize(any(), any());
  }

  @Test
  void isAllowedWhenAuthorizationManagerDeniesAllowedFalse() {
    given(this.authorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(false));
    boolean allowed = this.privilegeEvaluator.isAllowed("/test", TestAuthentication.authenticatedUser());
    assertThat(allowed).isFalse();
  }

  @Test
  void isAllowedWhenAuthorizationManagerAbstainsThenAllowedTrue() {
    given(this.authorizationManager.authorize(any(), any())).willReturn(null);
    boolean allowed = this.privilegeEvaluator.isAllowed("/test", TestAuthentication.authenticatedUser());
    assertThat(allowed).isTrue();
  }

  @Test
  void isAllowedExposesContextPathAndMatchesTheFullMvcPath() {
    RequestMatcherDelegatingAuthorizationManager manager = RequestMatcherDelegatingAuthorizationManager.builder()
            .add(pathPattern(HttpMethod.GET, "/app/admin/{id}"), (authentication, context) -> {
              ServerHttpExchange exchange = context.getRequest();
              assertThat(exchange.getRequestURI()).isEqualTo("/app/admin/1");
              assertThat(exchange.getRequestPath().contextPath().value()).isEqualTo("/app");
              assertThat(exchange.getRequestPath().pathWithinApplication().value()).isEqualTo("/admin/1");
              assertThat(context.getVariables()).containsEntry("id", "1");
              return new AuthorizationDecision(true);
            }).build();
    var evaluator = new AuthorizationManagerWebInvocationPrivilegeEvaluator(manager);
    assertThat(evaluator.isAllowed("/app", "/admin/1", HttpMethod.GET, TestAuthentication.authenticatedUser())).isTrue();
    assertThat(evaluator.isAllowed("/app", "/admin/1", HttpMethod.POST, TestAuthentication.authenticatedUser())).isFalse();
  }

  @Test
  void isAllowedPassesExchangeToAuthorizationManager() {
    this.privilegeEvaluator.isAllowed("/test", TestAuthentication.authenticatedUser());
    ArgumentCaptor<ServerHttpExchange> captor = ArgumentCaptor.forClass(ServerHttpExchange.class);
    verify(this.authorizationManager).authorize(any(), captor.capture());
    assertThat(captor.getValue().getRequestURI()).isEqualTo("/test");
  }

  @Test
  void setRequestTransformerWhenNullThenIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.privilegeEvaluator.setRequestTransformer(null));
  }

  @Test
  void isAllowedWhenRequestTransformerThenUsesRequestTransformerResult() {
    ServerHttpExchange request = new MockServerHttpExchange();
    given(this.requestTransformer.transform(any())).willReturn(request);
    this.privilegeEvaluator.setRequestTransformer(this.requestTransformer);

    this.privilegeEvaluator.isAllowed("/test", TestAuthentication.authenticatedUser());

    verify(this.authorizationManager).authorize(any(), eq(request));
  }

  @Test
  void isAllowedWhenInvokesDelegateThenCachesRequestPath() {
    RequestMatcherDelegatingAuthorizationManager authorizationManager = RequestMatcherDelegatingAuthorizationManager
            .builder()
            .add(pathPattern("/test/**"),
                    (authentication, ctx) -> this.authorizationManager.authorize(authentication, ctx.getRequest()))
            .build();
    AuthorizationManagerWebInvocationPrivilegeEvaluator privilegeEvaluator = new AuthorizationManagerWebInvocationPrivilegeEvaluator(
            authorizationManager);
    privilegeEvaluator.isAllowed("/test", TestAuthentication.authenticatedUser());
    verify(this.authorizationManager).authorize(any(), any());
  }

}
