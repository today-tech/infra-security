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

package infra.security.web.jaasapi;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;

import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.NameCallback;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.callback.TextInputCallback;
import javax.security.auth.callback.UnsupportedCallbackException;
import javax.security.auth.login.AppConfigurationEntry;
import javax.security.auth.login.AppConfigurationEntry.LoginModuleControlFlag;
import javax.security.auth.login.Configuration;
import javax.security.auth.login.LoginContext;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.jaas.JaasAuthenticationToken;
import infra.security.authentication.jaas.TestLoginModule;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests the JaasApiIntegrationFilter.
 *
 * @author Rob Winch
 */
public class JaasApiIntegrationFilterTests {

  private JaasApiIntegrationFilter filter;

  private MockRequest request;

  private MockResponse response;

  private Authentication token;

  private Subject authenticatedSubject;

  private Configuration testConfiguration;

  private CallbackHandler callbackHandler;

  @BeforeEach
  public void onBeforeTests() throws Exception {
    this.filter = new JaasApiIntegrationFilter();
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.authenticatedSubject = new Subject();
    this.authenticatedSubject.getPrincipals().add(() -> "principal");
    this.authenticatedSubject.getPrivateCredentials().add("password");
    this.authenticatedSubject.getPublicCredentials().add("username");
    this.callbackHandler = (callbacks) -> {
      for (Callback callback : callbacks) {
        if (callback instanceof NameCallback) {
          ((NameCallback) callback).setName("user");
        }
        else if (callback instanceof PasswordCallback) {
          ((PasswordCallback) callback).setPassword("password".toCharArray());
        }
        else if (callback instanceof TextInputCallback) {
          // ignore
        }
        else {
          throw new UnsupportedCallbackException(callback, "Unrecognized Callback " + callback);
        }
      }
    };
    this.testConfiguration = new Configuration() {
      @Override
      public void refresh() {
      }

      @Override
      public AppConfigurationEntry[] getAppConfigurationEntry(String name) {
        return new AppConfigurationEntry[] { new AppConfigurationEntry(TestLoginModule.class.getName(),
                LoginModuleControlFlag.REQUIRED, new HashMap<>()) };
      }
    };
    LoginContext ctx = new LoginContext("SubjectDoAsFilterTest", this.authenticatedSubject, this.callbackHandler,
            this.testConfiguration);
    ctx.login();
    this.token = new JaasAuthenticationToken("username", "password",
            AuthorityUtils.createAuthorityList("ROLE_ADMIN"), ctx);
    // just in case someone forgot to clear the context
    SecurityContextHolder.clearContext();
  }

  @AfterEach
  public void onAfterTests() {
    SecurityContextHolder.clearContext();
  }

  /**
   * Ensure a Subject was not setup in some other manner.
   */
  @Test
  public void currentSubjectNull() {
    assertThat(Subject.current()).isNull();
  }

  @Test
  public void obtainSubjectNullAuthentication() {
    assertNullSubject(this.filter.obtainSubject(new MockServerHttpExchange(request)));
  }

  @Test
  public void obtainSubjectNonJaasAuthentication() {
    Authentication authentication = new TestingAuthenticationToken("un", "pwd");
    authentication.setAuthenticated(true);
    SecurityContextHolder.getContext().setAuthentication(authentication);
    assertNullSubject(this.filter.obtainSubject(new MockServerHttpExchange(request)));
  }

  @Test
  public void obtainSubjectNullLoginContext() {
    this.token = new JaasAuthenticationToken("un", "pwd", AuthorityUtils.createAuthorityList("ROLE_ADMIN"), null);
    SecurityContextHolder.getContext().setAuthentication(this.token);
    assertNullSubject(this.filter.obtainSubject(new MockServerHttpExchange(request)));
  }

  @Test
  public void obtainSubjectNullSubject() throws Exception {
    LoginContext ctx = new LoginContext("obtainSubjectNullSubject", null, this.callbackHandler,
            this.testConfiguration);
    assertThat(ctx.getSubject()).isNull();
    this.token = new JaasAuthenticationToken("un", "pwd", AuthorityUtils.createAuthorityList("ROLE_ADMIN"), ctx);
    SecurityContextHolder.getContext().setAuthentication(this.token);
    assertNullSubject(this.filter.obtainSubject(new MockServerHttpExchange(request)));
  }

  @Test
  public void obtainSubject() {
    SecurityContextHolder.getContext().setAuthentication(this.token);
    assertThat(this.filter.obtainSubject(new MockServerHttpExchange(request))).isEqualTo(this.authenticatedSubject);
  }

  @Test
  public void doFilterCurrentSubjectPopulated() throws Exception {
    SecurityContextHolder.getContext().setAuthentication(this.token);
    assertJaasSubjectEquals(this.authenticatedSubject);
  }

  @Test
  public void doFilterAuthenticationNotAuthenticated() throws Exception {
    // Authentication is null, so no Subject is populated.
    this.token.setAuthenticated(false);
    SecurityContextHolder.getContext().setAuthentication(this.token);
    assertJaasSubjectEquals(null);
    this.filter.setCreateEmptySubject(true);
    assertJaasSubjectEquals(new Subject());
  }

  @Test
  public void doFilterAuthenticationNull() throws Exception {
    assertJaasSubjectEquals(null);
    this.filter.setCreateEmptySubject(true);
    assertJaasSubjectEquals(new Subject());
  }

  @Test
  public void doFilterUsesCustomSecurityContextHolderStrategy() throws Exception {
    SecurityContextHolderStrategy strategy = mock(SecurityContextHolderStrategy.class);
    given(strategy.getContext()).willReturn(new SecurityContextImpl(this.token));
    this.filter.setSecurityContextHolderStrategy(strategy);
    assertJaasSubjectEquals(this.authenticatedSubject);
  }

  private void assertJaasSubjectEquals(final Subject expectedValue) throws Exception {
    MockFilterChain chain = new MockFilterChain() {

      @Override
      public void doFilter(ServerHttpExchange requestContext) throws Exception {
        // See if the subject was updated
        Subject currentSubject = Subject.current();
        assertThat(currentSubject).isEqualTo(expectedValue);
        // run so we know the chain was executed
        super.doFilter(requestContext);
      }
    };
    this.filter.doFilter(new MockServerHttpExchange(request, response), chain);
    // ensure that the chain was actually invoked
    assertThat(chain.getRequest()).isNotNull();
  }

  private void assertNullSubject(Subject subject) {
    assertThat(subject).withFailMessage("Subject is expected to be null, but is not. Got " + subject).isNull();
  }

}
