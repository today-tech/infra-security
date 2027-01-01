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

package infra.security.web.authentication.rememberme;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import infra.context.MessageSource;
import infra.security.authentication.AccountStatusUserDetailsChecker;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.api.Cookie;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 */
@SuppressWarnings("unchecked")
public class AbstractRememberMeServicesTests {

  static User joe = new User("joe", "password", true, true, true, true, AuthorityUtils.createAuthorityList("ROLE_A"));

  MockUserDetailsService uds;

  @BeforeEach
  public void setup() {
    this.uds = new MockUserDetailsService(joe, false);
  }

  @Test
  public void nonBase64CookieShouldBeDetected() {
    assertThatExceptionOfType(InvalidCookieException.class)
            .isThrownBy(() -> new MockRememberMeServices(this.uds).decodeCookie("nonBase64CookieValue%"));
  }

  @Test
  public void setAndGetAreConsistent() throws Exception {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    assertThat(services.getCookieName()).isNotNull();
    assertThat(services.getParameter()).isNotNull();
    assertThat(services.getKey()).isEqualTo("xxxx");
    services.setParameter("rm");
    assertThat(services.getParameter()).isEqualTo("rm");
    services.setCookieName("kookie");
    assertThat(services.getCookieName()).isEqualTo("kookie");
    services.setTokenValiditySeconds(600);
    assertThat(services.getTokenValiditySeconds()).isEqualTo(600);
    assertThat(services.getUserDetailsService()).isSameAs(this.uds);
    AuthenticationDetailsSource ads = Mockito.mock(AuthenticationDetailsSource.class);
    services.setAuthenticationDetailsSource(ads);
    assertThat(services.getAuthenticationDetailsSource()).isSameAs(ads);
    services.afterPropertiesSet();
  }

  @Test
  public void cookieShouldBeCorrectlyEncodedAndDecoded() {
    String[] cookie = new String[] { "name:with:colon", "cookie", "tokens", "blah" };
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    String encoded = services.encodeCookie(cookie);
    // '=' aren't allowed in version 0 cookies.
    assertThat(encoded).doesNotEndWith("=");
    String[] decoded = services.decodeCookie(encoded);
    assertThat(decoded).containsExactly("name:with:colon", "cookie", "tokens", "blah");
  }

  @Test
  public void cookieWithOpenIDidentifierAsNameIsEncodedAndDecoded() {
    String[] cookie = new String[] { "https://id.openid.zz", "cookie", "tokens", "blah" };
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    String[] decoded = services.decodeCookie(services.encodeCookie(cookie));
    assertThat(decoded).hasSize(4);
    assertThat(decoded[0]).isEqualTo("https://id.openid.zz");
    // Check https (SEC-1410)
    cookie[0] = "https://id.openid.zz";
    decoded = services.decodeCookie(services.encodeCookie(cookie));
    assertThat(decoded).hasSize(4);
    assertThat(decoded[0]).isEqualTo("https://id.openid.zz");
  }

  @Test
  public void autoLoginShouldReturnNullIfNoLoginCookieIsPresented() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    assertThat(services.autoLogin(new MockServerHttpExchange(request, response))).isNull();
    // shouldn't try to invalidate our cookie
    assertThat(response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY)).isNull();
    request = new MockRequest();
    response = new MockResponse();
    // set non-login cookie
    request.setCookies(new Cookie("mycookie", "cookie"));
    assertThat(services.autoLogin(new MockServerHttpExchange(request, response))).isNull();
    assertThat(response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY)).isNull();
  }

  @Test
  public void successfulAutoLoginReturnsExpectedAuthentication() throws Exception {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.afterPropertiesSet();
    assertThat(services.getUserDetailsService()).isNotNull();
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    Authentication result = services.autoLogin(new MockServerHttpExchange(request, response));
    assertThat(result).isNotNull();
  }

  @Test
  public void autoLoginShouldFailIfCookieIsNotBase64() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    request.setCookies(new Cookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, "ZZZ"));
    Authentication result = services.autoLogin(new MockServerHttpExchange(request, response));
    assertThat(result).isNull();
    assertCookieCancelled(response);
  }

  @Test
  public void autoLoginShouldFailIfCookieIsEmpty() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    request.setCookies(new Cookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, ""));
    Authentication result = services.autoLogin(new MockServerHttpExchange(request, response));
    assertThat(result).isNull();
    assertCookieCancelled(response);
  }

  @Test
  public void autoLoginShouldFailIfInvalidCookieExceptionIsRaised() {
    MockRememberMeServices services = new MockRememberMeServices(new MockUserDetailsService(joe, true));
    MockRequest request = new MockRequest();
    // Wrong number of tokens
    request.setCookies(createLoginCookie("cookie:1"));
    MockResponse response = new MockResponse();
    Authentication result = services.autoLogin(new MockServerHttpExchange(request, response));
    assertThat(result).isNull();
    assertCookieCancelled(response);
  }

  @Test
  public void autoLoginShouldFailIfUserNotFound() {
    this.uds.setThrowException(true);
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    Authentication result = services.autoLogin(new MockServerHttpExchange(request, response));
    assertThat(result).isNull();
    assertCookieCancelled(response);
  }

  @Test
  public void autoLoginShouldFailIfUserAccountIsLocked() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.setUserDetailsChecker(new AccountStatusUserDetailsChecker());
    this.uds.toReturn = new User("joe", "password", false, true, true, true, joe.getAuthorities());
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    Authentication result = services.autoLogin(new MockServerHttpExchange(request, response));
    assertThat(result).isNull();
    assertCookieCancelled(response);
  }

  @Test
  public void loginFailShouldCancelCookie() {
    this.uds.setThrowException(true);
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    services.loginFail(new MockServerHttpExchange(request, response));
    assertCookieCancelled(response);
  }

  @Test
  public void logoutShouldCancelCookie() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.setCookieDomain("spring.io");
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    services.logout(new MockServerHttpExchange(request, response), Mockito.mock(Authentication.class));
    // Try again with null Authentication
    response = new MockResponse();
    services.logout(new MockServerHttpExchange(request, response), null);
    assertCookieCancelled(response);
    Cookie returnedCookie = response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY);
    assertThat(returnedCookie.getDomain()).isEqualTo("spring.io");
  }

  @Test
  public void cancelledCookieShouldUseSecureFlag() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.setCookieDomain("spring.io");
    services.setUseSecureCookie(true);
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    services.logout(new MockServerHttpExchange(request, response), Mockito.mock(Authentication.class));
    // Try again with null Authentication
    response = new MockResponse();
    services.logout(new MockServerHttpExchange(request, response), null);
    assertCookieCancelled(response);
    Cookie returnedCookie = response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY);
    assertThat(returnedCookie.getDomain()).isEqualTo("spring.io");
    assertThat(returnedCookie.getSecure()).isEqualTo(true);
  }

  @Test
  public void cancelledCookieShouldUseRequestIsSecure() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.setCookieDomain("spring.io");
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    request.setSecure(true);
    MockResponse response = new MockResponse();
    services.logout(new MockServerHttpExchange(request, response), Mockito.mock(Authentication.class));
    // Try again with null Authentication
    response = new MockResponse();
    services.logout(new MockServerHttpExchange(request, response), null);
    assertCookieCancelled(response);
    Cookie returnedCookie = response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY);
    assertThat(returnedCookie.getDomain()).isEqualTo("spring.io");
    assertThat(returnedCookie.getSecure()).isEqualTo(true);
  }

  @Test
  public void cookieTheftExceptionShouldBeRethrown() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds) {

      @Override
      protected UserDetails processAutoLoginCookie(String @NonNull [] cookieTokens, @NonNull ServerHttpExchange request) {
        throw new CookieTheftException("Pretending cookie was stolen");
      }

    };
    MockRequest request = new MockRequest();
    request.setCookies(createLoginCookie("cookie:1:2"));
    MockResponse response = new MockResponse();
    assertThatExceptionOfType(CookieTheftException.class).isThrownBy(() -> services.autoLogin(new MockServerHttpExchange(request, response)));
  }

  @Test
  public void loginSuccessCallsOnLoginSuccessCorrectly() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    Authentication auth = UsernamePasswordAuthenticationToken.unauthenticated("joe", "password");
    // No parameter set
    services.loginSuccess(new MockServerHttpExchange(request, response), auth);
    assertThat(services.loginSuccessCalled).isFalse();
    // Parameter set to true
    services = new MockRememberMeServices(this.uds);
    request.setParameter(AbstractRememberMeServices.DEFAULT_PARAMETER, "true");
    services.loginSuccess(new MockServerHttpExchange(request, response), auth);
    assertThat(services.loginSuccessCalled).isTrue();
    // Different parameter name, set to true
    services = new MockRememberMeServices(this.uds);
    services.setParameter("my_parameter");
    request.setParameter("my_parameter", "true");
    services.loginSuccess(new MockServerHttpExchange(request, response), auth);
    assertThat(services.loginSuccessCalled).isTrue();
    // Parameter set to false
    services = new MockRememberMeServices(this.uds);
    request.setParameter(AbstractRememberMeServices.DEFAULT_PARAMETER, "false");
    services.loginSuccess(new MockServerHttpExchange(request, response), auth);
    assertThat(services.loginSuccessCalled).isFalse();
    // alwaysRemember set to true
    services = new MockRememberMeServices(this.uds);
    services.setAlwaysRemember(true);
    services.loginSuccess(new MockServerHttpExchange(request, response), auth);
    assertThat(services.loginSuccessCalled).isTrue();
  }

  @Test
  void issueAndCancelCookieUseTheSameApplicationPath() {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.setCookieName("remember");
    MockServerHttpExchange login = get("/app/login").buildContext("/app");
    services.setCookie(new String[] { "value" }, 1000, login);
    assertThat(login.getResponse().getCookie("remember").getPath()).isEqualTo("/app");
    MockServerHttpExchange logout = get("/app/logout").buildContext("/app");
    services.cancelCookie(logout);
    assertThat(logout.getResponse().getCookie("remember").getPath()).isEqualTo("/app");
  }

  @Test
  public void setCookieUsesCorrectNamePathAndValue() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockRememberMeServices services = new MockRememberMeServices(this.uds) {
      @Override
      protected String encodeCookie(String[] cookieTokens) {
        return cookieTokens[0];
      }
    };
    services.setCookieName("mycookiename");
    services.setCookie(new String[] { "mycookie" }, 1000, new MockServerHttpExchange(request, response));
    Cookie cookie = response.getCookie("mycookiename");
    assertThat(cookie).isNotNull();
    assertThat(cookie.getValue()).isEqualTo("mycookie");
    assertThat(cookie.getName()).isEqualTo("mycookiename");
    assertThat(cookie.getPath()).isEqualTo("/");
    assertThat(cookie.getSecure()).isFalse();
  }

  @Test
  public void setCookieSetsSecureFlagIfConfigured() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockRememberMeServices services = new MockRememberMeServices(this.uds) {
      @Override
      protected String encodeCookie(String[] cookieTokens) {
        return cookieTokens[0];
      }
    };
    services.setUseSecureCookie(true);
    services.setCookie(new String[] { "mycookie" }, 1000, new MockServerHttpExchange(request, response));
    Cookie cookie = response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY);
    assertThat(cookie.getSecure()).isTrue();
  }

  @Test
  public void setCookieSetsIsHttpOnlyFlagByDefault() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    services.setCookie(new String[] { "mycookie" }, 1000, new MockServerHttpExchange(request, response));
    Cookie cookie = response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY);
    assertThat(cookie.isHttpOnly()).isTrue();
  }

  @Test
  public void setCookieDomainValue() {
    MockRememberMeServices services = new MockRememberMeServices();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    services.setCookieName("mycookiename");
    services.setCookieDomain("spring.io");
    services.setCookie(new String[] { "mycookie" }, 1000, new MockServerHttpExchange(request, response));
    Cookie cookie = response.getCookie("mycookiename");
    assertThat(cookie).isNotNull();
    assertThat(cookie.getDomain()).isEqualTo("spring.io");
  }

  @Test
  public void setMessageSourceWhenNullThenThrowsException() {
    MockRememberMeServices services = new MockRememberMeServices();
    assertThatIllegalArgumentException().isThrownBy(() -> services.setMessageSource(null));
  }

  @Test
  public void setMessageSourceWhenNotNullThenCanGet() {
    MessageSource source = mock(MessageSource.class);
    MockRememberMeServices services = new MockRememberMeServices();
    services.setMessageSource(source);
    String code = "code";
    services.messages.getMessage(code);
    verify(source).getMessage(eq(code), any(), any());
  }

  private Cookie[] createLoginCookie(String cookieToken) {
    MockRememberMeServices services = new MockRememberMeServices(this.uds);
    Cookie cookie = new Cookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY,
            services.encodeCookie(StringUtils.delimitedListToStringArray(cookieToken, ":")));
    return new Cookie[] { cookie };
  }

  private void assertCookieCancelled(MockResponse response) {
    Cookie returnedCookie = response.getCookie(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY);
    assertThat(returnedCookie).isNotNull();
    assertThat(returnedCookie.getMaxAge()).isZero();
  }

  static class MockRememberMeServices extends AbstractRememberMeServices {

    boolean loginSuccessCalled;

    MockRememberMeServices(String key, UserDetailsService userDetailsService) {
      super(key, userDetailsService);
    }

    MockRememberMeServices(UserDetailsService userDetailsService) {
      super("xxxx", userDetailsService);
    }

    MockRememberMeServices() {
      this(new MockUserDetailsService(null, false));
    }

    @Override
    protected void onLoginSuccess(ServerHttpExchange request, Authentication successfulAuthentication) {
      this.loginSuccessCalled = true;
    }

    @Override
    protected UserDetails processAutoLoginCookie(String @NonNull [] cookieTokens, @NonNull ServerHttpExchange request) throws RememberMeAuthenticationException {
      if (cookieTokens.length != 3) {
        throw new InvalidCookieException("deliberate exception");
      }
      UserDetails user = getUserDetailsService().loadUserByUsername("joe");
      return user;
    }

  }

  public static class MockUserDetailsService implements UserDetailsService {

    private UserDetails toReturn;

    private boolean throwException;

    public MockUserDetailsService() {
      this(null, false);
    }

    public MockUserDetailsService(UserDetails toReturn, boolean throwException) {
      this.toReturn = toReturn;
      this.throwException = throwException;
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
      if (this.throwException) {
        throw new UsernameNotFoundException("as requested by mock");
      }
      return this.toReturn;
    }

    public void setThrowException(boolean value) {
      this.throwException = value;
    }

  }

}
