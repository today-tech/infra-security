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

package infra.security.test.web.mock.request;

import org.jspecify.annotations.Nullable;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;

import infra.beans.factory.BeanFactoryUtils;
import infra.context.ApplicationContext;
import infra.core.AttributeAccessor;
import infra.core.conversion.Converter;
import infra.core.io.DefaultResourceLoader;
import infra.core.io.Resource;
import infra.core.io.ResourceLoader;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.oauth2.client.OAuth2AuthorizeRequest;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import infra.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.client.web.method.annotation.OAuth2AuthorizedClientArgumentResolver;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.OAuth2TokenIntrospectionClaimNames;
import infra.security.oauth2.core.oidc.IdTokenClaimNames;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.core.oidc.OidcUserInfo;
import infra.security.oauth2.core.oidc.user.DefaultOidcUser;
import infra.security.oauth2.core.oidc.user.OidcUser;
import infra.security.oauth2.core.oidc.user.OidcUserAuthority;
import infra.security.oauth2.core.user.DefaultOAuth2User;
import infra.security.oauth2.core.user.OAuth2User;
import infra.security.oauth2.core.user.OAuth2UserAuthority;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtClaimNames;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import infra.security.oauth2.server.resource.introspection.OAuth2IntrospectionAuthenticatedPrincipal;
import infra.security.test.context.TestSecurityContextHolder;
import infra.security.test.context.TestSecurityContextHolderStrategyAdapter;
import infra.security.test.web.mock.setup.SecurityMockMvcConfigurers;
import infra.security.test.web.support.WebTestUtils;
import infra.security.util.X509ClientCertificates;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.CsrfTokenRepository;
import infra.security.web.csrf.CsrfTokenRequestHandler;
import infra.security.web.csrf.DeferredCsrfToken;
import infra.security.web.csrf.HttpSessionCsrfTokenRepository;
import infra.test.util.ReflectionTestUtils;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.util.Assert;
import infra.util.ClassUtils;
import infra.util.DigestUtils;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.handler.method.ParameterResolvingRegistry;
import infra.web.handler.method.ParameterResolvingStrategy;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

/**
 * Contains {@link MockMvc} {@link MockRequestCustomizer} implementations for Spring
 * Security.
 *
 * @author Rob Winch
 */
public final class SecurityMockMvcRequestCustomizers {

  private static final SecurityContextHolderStrategy DEFAULT_SECURITY_CONTEXT_HOLDER_STRATEGY = new TestSecurityContextHolderStrategyAdapter();

  private SecurityMockMvcRequestCustomizers() {
  }

  /**
   * Creates a DigestRequestCustomizer that enables easily adding digest based
   * authentication to a request.
   *
   * @return the DigestRequestCustomizer to use
   */
  public static DigestRequestCustomizer digest() {
    return new DigestRequestCustomizer();
  }

  /**
   * Creates a DigestRequestCustomizer that enables easily adding digest based
   * authentication to a request.
   *
   * @param username the username to use
   * @return the DigestRequestCustomizer to use
   */
  public static DigestRequestCustomizer digest(String username) {
    return digest().username(username);
  }

  /**
   * Populates the provided X509Certificate instances on the request.
   *
   * @param certificates the X509Certificate instances to populate
   * @return the
   * {@link MockRequestCustomizer} to use.
   */
  public static MockRequestCustomizer x509(X509Certificate... certificates) {
    return new X509RequestCustomizer(certificates);
  }

  /**
   * Finds an X509Certificate using a resourceName and populates it on the request.
   *
   * @param resourceName the name of the X509Certificate resource
   * @return the
   * {@link MockRequestCustomizer} to use.
   */
  public static MockRequestCustomizer x509(String resourceName) throws IOException, CertificateException {
    ResourceLoader loader = new DefaultResourceLoader();
    Resource resource = loader.getResource(resourceName);
    InputStream inputStream = resource.getInputStream();
    CertificateFactory certFactory = CertificateFactory.getInstance("X.509");
    X509Certificate certificate = (X509Certificate) certFactory.generateCertificate(inputStream);
    return x509(certificate);
  }

  /**
   * Creates a {@link MockRequestCustomizer} that will automatically populate a valid
   * {@link CsrfToken} in the request.
   *
   * @return the {@link CsrfRequestCustomizer} for further customizations.
   */
  public static CsrfRequestCustomizer csrf() {
    return new CsrfRequestCustomizer();
  }

  /**
   * Creates a {@link MockRequestCustomizer} that can be used to ensure that the
   * resulting request is ran with the user in the {@link TestSecurityContextHolder}.
   *
   * @return the {@link MockRequestCustomizer} to use
   */
  public static MockRequestCustomizer testSecurityContext() {
    return new TestSecurityContextHolderCustomizer();
  }

  /**
   * Establish a {@link SecurityContext} that has a
   * {@link UsernamePasswordAuthenticationToken} for the
   * {@link Authentication#getPrincipal()} and a {@link User} for the
   * {@link UsernamePasswordAuthenticationToken#getPrincipal()}. All details are
   * declarative and do not require that the user actually exists.
   *
   * <p>
   * The support works by associating the user to the ServerHttpExchange. To associate
   * the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @param username the username to populate
   * @return the {@link UserRequestCustomizer} for additional customization
   */
  public static UserRequestCustomizer user(String username) {
    return new UserRequestCustomizer(username);
  }

  /**
   * Establish a {@link SecurityContext} that has a
   * {@link UsernamePasswordAuthenticationToken} for the
   * {@link Authentication#getPrincipal()} and a custom {@link UserDetails} for the
   * {@link UsernamePasswordAuthenticationToken#getPrincipal()}. All details are
   * declarative and do not require that the user actually exists.
   *
   * <p>
   * The support works by associating the user to the ServerHttpExchange. To associate
   * the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @param user the UserDetails to populate
   * @return the {@link MockRequestCustomizer} to use
   */
  public static MockRequestCustomizer user(UserDetails user) {
    return new UserDetailsRequestCustomizer(user);
  }

  /**
   * Establish a {@link SecurityContext} that has a {@link JwtAuthenticationToken} for
   * the {@link Authentication} and a {@link Jwt} for the
   * {@link Authentication#getPrincipal()}. All details are declarative and do not
   * require the JWT to be valid.
   *
   * <p>
   * The support works by associating the authentication to the ServerHttpExchange. To
   * associate the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @return the {@link JwtRequestCustomizer} for additional customization
   */
  public static JwtRequestCustomizer jwt() {
    return new JwtRequestCustomizer();
  }

  /**
   * Establish a {@link SecurityContext} that has a {@link BearerTokenAuthentication}
   * for the {@link Authentication} and a {@link OAuth2AuthenticatedPrincipal} for the
   * {@link Authentication#getPrincipal()}. All details are declarative and do not
   * require the token to be valid
   *
   * <p>
   * The support works by associating the authentication to the ServerHttpExchange. To
   * associate the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @return the {@link OpaqueTokenRequestCustomizer} for additional customization
   */
  public static OpaqueTokenRequestCustomizer opaqueToken() {
    return new OpaqueTokenRequestCustomizer();
  }

  /**
   * Establish a {@link SecurityContext} that uses the specified {@link Authentication}
   * for the {@link Authentication#getPrincipal()} and a custom {@link UserDetails}. All
   * details are declarative and do not require that the user actually exists.
   *
   * <p>
   * The support works by associating the user to the ServerHttpExchange. To associate
   * the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @param authentication the Authentication to populate
   * @return the {@link MockRequestCustomizer} to use
   */
  public static MockRequestCustomizer authentication(Authentication authentication) {
    return new AuthenticationRequestCustomizer(authentication);
  }

  /**
   * Establish a {@link SecurityContext} that uses an
   * {@link AnonymousAuthenticationToken}. This is useful when a user wants to run a
   * majority of tests as a specific user and wishes to override a few methods to be
   * anonymous. For example:
   *
   * <pre>
   * <code>
   * public class SecurityTests {
   *     &#064;Before
   *     public void setup() {
   *         mockMvc = MockMvcBuilders
   *             .webAppContextSetup(context)
   *             .defaultRequest(get("/").with(user("user")))
   *             .build();
   *     }
   *
   *     &#064;Test
   *     public void anonymous() {
   *         mockMvc.perform(get("anonymous").with(anonymous()));
   *     }
   *     // ... lots of tests ran with a default user ...
   * }
   * </code> </pre>
   *
   * @return the {@link MockRequestCustomizer} to use
   */
  public static MockRequestCustomizer anonymous() {
    return new AnonymousRequestCustomizer();
  }

  /**
   * Establish the specified {@link SecurityContext} to be used.
   *
   * <p>
   * This works by associating the user to the {@link ServerHttpExchange}. To associate
   * the request to the {@link SecurityContextHolder} you need to ensure that the
   * {@link SecurityContextHolderFilter} (i.e. INFRA Security's FilterChainProxy
   * will typically do this) is associated with the {@link MockMvc} instance.
   * </p>
   */
  public static MockRequestCustomizer securityContext(SecurityContext securityContext) {
    return new SecurityContextRequestCustomizer(securityContext);
  }

  /**
   * Convenience mechanism for setting the Authorization header to use HTTP Basic with
   * the given username and password. This method will automatically perform the
   * necessary Base64 encoding.
   *
   * @param username the username to include in the Authorization header.
   * @param password the password to include in the Authorization header.
   * @return the {@link MockRequestCustomizer} to use
   */
  public static MockRequestCustomizer httpBasic(String username, String password) {
    return new HttpBasicRequestCustomizer(username, password);
  }

  /**
   * Establish a {@link SecurityContext} that has a {@link OAuth2AuthenticationToken}
   * for the {@link Authentication}, a {@link OAuth2User} as the principal, and a
   * {@link OAuth2AuthorizedClient} in the session. All details are declarative and do
   * not require associated tokens to be valid.
   *
   * <p>
   * The support works by associating the authentication to the ServerHttpExchange. To
   * associate the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @return the {@link OidcLoginRequestCustomizer} for additional customization
   */
  public static OAuth2LoginRequestCustomizer oauth2Login() {
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-token", null,
            null, Collections.singleton("read"));
    return new OAuth2LoginRequestCustomizer(accessToken);
  }

  /**
   * Establish a {@link SecurityContext} that has a {@link OAuth2AuthenticationToken}
   * for the {@link Authentication}, a {@link OidcUser} as the principal, and a
   * {@link OAuth2AuthorizedClient} in the session. All details are declarative and do
   * not require associated tokens to be valid.
   *
   * <p>
   * The support works by associating the authentication to the ServerHttpExchange. To
   * associate the request to the SecurityContextHolder you need to ensure that the
   * SecurityContextHolderFilter is associated with the MockMvc instance. A few
   * ways to do this are:
   * </p>
   *
   * <ul>
   * <li>Invoking apply {@link SecurityMockMvcConfigurers#infraSecurity()}</li>
   * <li>Adding INFRA Security's FilterChainProxy to MockMvc</li>
   * <li>Manually adding {@link SecurityContextHolderFilter} to the MockMvc
   * instance may make sense when using MockMvcBuilders standaloneSetup</li>
   * </ul>
   *
   * @return the {@link OidcLoginRequestCustomizer} for additional customization
   */
  public static OidcLoginRequestCustomizer oidcLogin() {
    OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "access-token", null,
            null, Collections.singleton("read"));
    return new OidcLoginRequestCustomizer(accessToken);
  }

  /**
   * Establish an {@link OAuth2AuthorizedClient} in the session. All details are
   * declarative and do not require associated tokens to be valid.
   *
   * <p>
   * The support works by associating the authorized client to the ServerHttpExchange
   * using an {@link OAuth2AuthorizedClientRepository}
   * </p>
   *
   * @return the {@link OAuth2ClientRequestCustomizer} for additional customization
   */
  public static OAuth2ClientRequestCustomizer oauth2Client() {
    return new OAuth2ClientRequestCustomizer();
  }

  /**
   * Establish an {@link OAuth2AuthorizedClient} in the session. All details are
   * declarative and do not require associated tokens to be valid.
   *
   * <p>
   * The support works by associating the authorized client to the ServerHttpExchange
   * using an {@link OAuth2AuthorizedClientRepository}
   * </p>
   *
   * @param registrationId The registration id for the {@link OAuth2AuthorizedClient}
   * @return the {@link OAuth2ClientRequestCustomizer} for additional customization
   */
  public static OAuth2ClientRequestCustomizer oauth2Client(String registrationId) {
    return new OAuth2ClientRequestCustomizer(registrationId);
  }

  private static SecurityContextHolderStrategy getSecurityContextHolderStrategy(MockRequest request) {
    ApplicationContext context = request.getApplicationContext();
    if (context == null) {
      return DEFAULT_SECURITY_CONTEXT_HOLDER_STRATEGY;
    }
    if (context.getBeanNamesForType(SecurityContextHolderStrategy.class).length == 0) {
      return DEFAULT_SECURITY_CONTEXT_HOLDER_STRATEGY;
    }
    return context.getBean(SecurityContextHolderStrategy.class);
  }

  /**
   * Populates the X509Certificate instances onto the request
   */
  private static final class X509RequestCustomizer implements MockRequestCustomizer {

    private final X509Certificate[] certificates;

    private X509RequestCustomizer(X509Certificate... certificates) {
      Assert.notNull(certificates, "X509Certificate is required");
      this.certificates = certificates;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      context.setAttribute(X509ClientCertificates.ATTRIBUTE, this.certificates);
    }

  }

  /**
   * Populates a valid {@link CsrfToken} into the request.
   *
   * @author Rob Winch
   */
  public static final class CsrfRequestCustomizer implements MockRequestCustomizer {

    private static final byte[] INVALID_TOKEN_BYTES = new byte[] { 1, 1, 1, 96, 99, 98 };

    private static final String INVALID_TOKEN_VALUE = Base64.getEncoder().encodeToString(INVALID_TOKEN_BYTES);

    private boolean asHeader;

    private boolean useInvalidToken;

    private CsrfRequestCustomizer() {
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      CsrfTokenRepository repository = WebTestUtils.getCsrfTokenRepository(context);
      CsrfTokenRequestHandler handler = WebTestUtils.getCsrfTokenRequestHandler(context);
      Assert.isTrue(handler != null, "No CsrfTokenRequestHandler found");
      if (!(repository instanceof TestCsrfTokenRepository)) {
        repository = new TestCsrfTokenRepository(new HttpSessionCsrfTokenRepository());
        WebTestUtils.setCsrfTokenRepository(context, repository);
      }
      TestCsrfTokenRepository.enable(request);
      DeferredCsrfToken deferredCsrfToken = repository.loadDeferredToken(context);
      handler.handle(context, deferredCsrfToken);
      CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
      if (token == null) {
        return;
      }
      String tokenValue = this.useInvalidToken ? INVALID_TOKEN_VALUE : token.getToken();
      if (this.asHeader) {
        request.addHeader(token.getHeaderName(), tokenValue);
      }
      else {
        request.setParameter(token.getParameterName(), tokenValue);
      }
    }

    /**
     * Instead of using the {@link CsrfToken} as a request parameter (default) will
     * populate the {@link CsrfToken} as a header.
     *
     * @return the {@link CsrfRequestCustomizer} for additional customizations
     */
    public CsrfRequestCustomizer asHeader() {
      this.asHeader = true;
      return this;
    }

    /**
     * Populates an invalid token value on the request.
     *
     * @return the {@link CsrfRequestCustomizer} for additional customizations
     */
    public CsrfRequestCustomizer useInvalidToken() {
      this.useInvalidToken = true;
      return this;
    }

    /**
     * Used to wrap the CsrfTokenRepository to provide support for testing when the
     * request is wrapped (i.e. Spring Session is in use).
     */
    static class TestCsrfTokenRepository implements CsrfTokenRepository {

      static final String TOKEN_ATTR_NAME = TestCsrfTokenRepository.class.getName().concat(".TOKEN");

      static final String ENABLED_ATTR_NAME = TestCsrfTokenRepository.class.getName().concat(".ENABLED");

      private final CsrfTokenRepository delegate;

      TestCsrfTokenRepository(CsrfTokenRepository delegate) {
        this.delegate = delegate;
      }

      @Override
      public CsrfToken generateToken(ServerHttpExchange context) {
        return this.delegate.generateToken(context);
      }

      @Override
      public void saveToken(@Nullable CsrfToken token, ServerHttpExchange context) {
        if (isEnabled(context)) {
          context.setAttribute(TOKEN_ATTR_NAME, token);
        }
        else {
          this.delegate.saveToken(token, context);
        }
      }

      @Override
      public @Nullable CsrfToken loadToken(ServerHttpExchange context) {
        if (isEnabled(context)) {
          return (CsrfToken) context.getAttribute(TOKEN_ATTR_NAME);
        }
        else {
          return this.delegate.loadToken(context);
        }
      }

      static void enable(AttributeAccessor request) {
        request.setAttribute(ENABLED_ATTR_NAME, Boolean.TRUE);
      }

      boolean isEnabled(ServerHttpExchange request) {
        return Boolean.TRUE.equals(request.getAttribute(ENABLED_ATTR_NAME));
      }

    }

  }

  public static class DigestRequestCustomizer implements MockRequestCustomizer {

    private String username = "user";

    private String password = "password";

    private String realm = "INFRA Security";

    private String nonce = generateNonce(60);

    private String qop = "auth";

    private String nc = "00000001";

    private String cnonce = "c822c727a648aba7";

    /**
     * Configures the username to use
     *
     * @param username the username to use
     * @return the DigestRequestCustomizer for further customization
     */
    private DigestRequestCustomizer username(String username) {
      Assert.notNull(username, "username is required");
      this.username = username;
      return this;
    }

    /**
     * Configures the password to use
     *
     * @param password the password to use
     * @return the DigestRequestCustomizer for further customization
     */
    public DigestRequestCustomizer password(String password) {
      Assert.notNull(password, "password is required");
      this.password = password;
      return this;
    }

    /**
     * Configures the realm to use
     *
     * @param realm the realm to use
     * @return the DigestRequestCustomizer for further customization
     */
    public DigestRequestCustomizer realm(String realm) {
      Assert.notNull(realm, "realm is required");
      this.realm = realm;
      return this;
    }

    private static String generateNonce(int validitySeconds) {
      long expiryTime = System.currentTimeMillis() + (validitySeconds * 1000);
      String toDigest = expiryTime + ":" + "key";
      String signatureValue = md5Hex(toDigest);
      String nonceValue = expiryTime + ":" + signatureValue;
      return new String(Base64.getEncoder().encode(nonceValue.getBytes()));
    }

    private String createAuthorizationHeader(MockRequest request) {
      String uri = request.getRequestURI();
      String responseDigest = generateDigest(this.username, this.realm, this.password, request.getMethod(), uri,
              this.qop, this.nonce, this.nc, this.cnonce);
      return "Digest username=\"" + this.username + "\", realm=\"" + this.realm + "\", nonce=\"" + this.nonce
              + "\", uri=\"" + uri + "\", response=\"" + responseDigest + "\", qop=" + this.qop + ", nc="
              + this.nc + ", cnonce=\"" + this.cnonce + "\"";
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      request.addHeader("Authorization", createAuthorizationHeader(request));
    }

    /**
     * Computes the <code>response</code> portion of a Digest authentication header.
     * Both the server and user agent should compute the <code>response</code>
     * independently. Provided as a static method to simplify the coding of user
     * agents.
     *
     * @param username the user's login name.
     * @param realm the name of the realm.
     * @param password the user's password in plaintext or ready-encoded.
     * @param httpMethod the HTTP request method (GET, POST etc.)
     * @param uri the request URI.
     * @param qop the qop directive, or null if not set.
     * @param nonce the nonce supplied by the server
     * @param nc the "nonce-count" as defined in RFC 2617.
     * @param cnonce opaque string supplied by the client when qop is set.
     * @return the MD5 of the digest authentication response, encoded in hex
     * @throws IllegalArgumentException if the supplied qop value is unsupported.
     */
    private static String generateDigest(String username, String realm, String password,
            @Nullable String httpMethod, @Nullable String uri, String qop, String nonce, String nc, String cnonce)
            throws IllegalArgumentException {
      String a1Md5 = encodePasswordInA1Format(username, realm, password);
      String a2 = httpMethod + ":" + uri;
      String a2Md5 = md5Hex(a2);
      if (qop == null) {
        // as per RFC 2069 compliant clients (also reaffirmed by RFC 2617)
        return md5Hex(a1Md5 + ":" + nonce + ":" + a2Md5);
      }
      if ("auth".equals(qop)) {
        // As per RFC 2617 compliant clients
        return md5Hex(a1Md5 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + a2Md5);
      }
      throw new IllegalArgumentException("This method does not support a qop: '" + qop + "'");
    }

    static String encodePasswordInA1Format(String username, String realm, String password) {
      return md5Hex(username + ":" + realm + ":" + password);
    }

    private static String md5Hex(String a2) {
      return DigestUtils.md5DigestAsHex(a2.getBytes(StandardCharsets.UTF_8));
    }

  }

  /**
   * Support class for {@link MockRequestCustomizer}'s that establish a INFRA Security
   * context
   */
  private abstract static class SecurityContextRequestCustomizerSupport {

    /**
     * Saves the specified {@link Authentication} into an empty
     * {@link SecurityContext} using the {@link SecurityContextRepository}.
     *
     * @param authentication the {@link Authentication} to save
     * @param request the {@link MockRequest} to use
     * @param context the {@link ServerHttpExchange} to use
     */
    final void save(Authentication authentication, MockRequest request, ServerHttpExchange context) {
      SecurityContext securityContext = getSecurityContextHolderStrategy(request).createEmptyContext();
      securityContext.setAuthentication(authentication);
      save(securityContext, request, context);
    }

    /**
     * Saves the {@link SecurityContext} using the {@link SecurityContextRepository}
     *
     * @param securityContext the {@link SecurityContext} to save
     * @param request the {@link MockRequest} to use
     * @param context the {@link ServerHttpExchange} to use
     */
    final void save(SecurityContext securityContext, MockRequest request, ServerHttpExchange context) {
      SecurityContextRepository securityContextRepository = WebTestUtils.getSecurityContextRepository(context);
      boolean isTestRepository = securityContextRepository instanceof TestSecurityContextRepository;
      if (!isTestRepository) {
        securityContextRepository = new TestSecurityContextRepository(securityContextRepository);
        WebTestUtils.setSecurityContextRepository(context, securityContextRepository);
      }
      securityContextRepository.saveContext(securityContext, context);
    }

    /**
     * Used to wrap the SecurityContextRepository to provide support for testing in
     * stateless mode
     */
    static final class TestSecurityContextRepository implements SecurityContextRepository {

      private static final String ATTR_NAME = TestSecurityContextRepository.class.getName().concat(".REPO");

      private final SecurityContextRepository delegate;

      private TestSecurityContextRepository(SecurityContextRepository delegate) {
        this.delegate = delegate;
      }

      @Override
      public SecurityContext loadContext(ServerHttpExchange context) {
        SecurityContext result = getContext(context);
        // always load from the delegate to ensure the request/response in the
        // holder are updated
        // remember the SecurityContextRepository is used in many different
        // locations
        SecurityContext delegateResult = this.delegate.loadContext(context);
        return result != null ? result : delegateResult;
      }

      @Override
      public void saveContext(SecurityContext context, ServerHttpExchange http) {
        http.setAttribute(ATTR_NAME, context);
        this.delegate.saveContext(context, http);
      }

      @Override
      public boolean containsContext(ServerHttpExchange context) {
        return getContext(context) != null || this.delegate.containsContext(context);
      }

      private static SecurityContext getContext(AttributeAccessor request) {
        return (SecurityContext) request.getAttribute(ATTR_NAME);
      }

    }

  }

  /**
   * Associates the {@link SecurityContext} found in
   * {@link TestSecurityContextHolder#getContext()} with the
   * {@link MockRequest}.
   *
   * @author Rob Winch
   */
  private static final class TestSecurityContextHolderCustomizer extends SecurityContextRequestCustomizerSupport
          implements MockRequestCustomizer {

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      // TestSecurityContextHolder is only a default value
      SecurityContext existingContext = TestSecurityContextRepository.getContext(request);
      if (existingContext != null) {
        return;
      }
      SecurityContextHolderStrategy strategy = getSecurityContextHolderStrategy(request);
      SecurityContext empty = strategy.createEmptyContext();
      SecurityContext securityContext = strategy.getContext();
      if (!empty.equals(securityContext)) {
        save(securityContext, request, context);
      }
    }

  }

  /**
   * Associates the specified {@link SecurityContext} with the
   * {@link MockRequest}.
   *
   * @author Rob Winch
   */
  private static final class SecurityContextRequestCustomizer extends SecurityContextRequestCustomizerSupport
          implements MockRequestCustomizer {

    private final SecurityContext securityContext;

    private SecurityContextRequestCustomizer(SecurityContext securityContext) {
      this.securityContext = securityContext;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      save(this.securityContext, request, context);
    }

  }

  /**
   * Sets the specified {@link Authentication} on an empty {@link SecurityContext} and
   * associates it to the {@link MockRequest}
   *
   * @author Rob Winch
   *
   */
  private static final class AuthenticationRequestCustomizer extends SecurityContextRequestCustomizerSupport
          implements MockRequestCustomizer {

    private final Authentication authentication;

    private AuthenticationRequestCustomizer(Authentication authentication) {
      this.authentication = authentication;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      SecurityContext context_ = getSecurityContextHolderStrategy(request).createEmptyContext();
      context_.setAuthentication(this.authentication);
      save(this.authentication, request, context);
    }

  }

  /**
   * Creates a {@link UsernamePasswordAuthenticationToken} and sets the
   * {@link UserDetails} as the principal and associates it to the
   * {@link MockRequest}.
   *
   * @author Rob Winch
   */
  private static final class UserDetailsRequestCustomizer implements MockRequestCustomizer {

    private final AuthenticationRequestCustomizer delegate;

    UserDetailsRequestCustomizer(UserDetails user) {
      Authentication token = UsernamePasswordAuthenticationToken.authenticated(user, user.getPassword(), user.getAuthorities());
      this.delegate = new AuthenticationRequestCustomizer(token);
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      this.delegate.customize(request, context);
    }

  }

  /**
   * Creates a {@link UsernamePasswordAuthenticationToken} and sets the principal to be
   * a {@link User} and associates it to the {@link MockRequest}.
   *
   * @author Rob Winch
   */
  public static final class UserRequestCustomizer extends SecurityContextRequestCustomizerSupport
          implements MockRequestCustomizer {

    private String username;

    private String password = "password";

    private static final String ROLE_PREFIX = "ROLE_";

    private Collection<? extends GrantedAuthority> authorities = AuthorityUtils.createAuthorityList("ROLE_USER");

    private boolean enabled = true;

    private boolean accountNonExpired = true;

    private boolean credentialsNonExpired = true;

    private boolean accountNonLocked = true;

    /**
     * Creates a new instance with the given username
     *
     * @param username the username to use
     */
    private UserRequestCustomizer(String username) {
      Assert.notNull(username, "username is required");
      this.username = username;
    }

    /**
     * Specify the roles of the user to authenticate as. This method is similar to
     * {@link #authorities(GrantedAuthority...)}, but just not as flexible.
     *
     * @param roles The roles to populate. Note that if the role does not start with
     * {@link #ROLE_PREFIX} it will automatically be prepended. This means by default
     * {@code roles("ROLE_USER")} and {@code roles("USER")} are equivalent.
     * @return the UserRequestCustomizer for further customizations
     * @see #authorities(GrantedAuthority...)
     * @see #ROLE_PREFIX
     */
    public UserRequestCustomizer roles(String... roles) {
      List<GrantedAuthority> authorities = new ArrayList<>(roles.length);
      for (String role : roles) {
        Assert.isTrue(!role.startsWith(ROLE_PREFIX), () -> "Role should not start with " + ROLE_PREFIX
                + " since this method automatically prefixes with this value. Got " + role);
        authorities.add(new SimpleGrantedAuthority(ROLE_PREFIX + role));
      }
      this.authorities = authorities;
      return this;
    }

    /**
     * Populates the user's {@link GrantedAuthority}'s. The default is ROLE_USER.
     *
     * @return the UserRequestCustomizer for further customizations
     * @see #roles(String...)
     */
    public UserRequestCustomizer authorities(GrantedAuthority... authorities) {
      return authorities(Arrays.asList(authorities));
    }

    /**
     * Populates the user's {@link GrantedAuthority}'s. The default is ROLE_USER.
     *
     * @return the UserRequestCustomizer for further customizations
     * @see #roles(String...)
     */
    public UserRequestCustomizer authorities(Collection<? extends GrantedAuthority> authorities) {
      this.authorities = authorities;
      return this;
    }

    /**
     * Populates the user's password. The default is "password"
     *
     * @param password the user's password
     * @return the UserRequestCustomizer for further customizations
     */
    public UserRequestCustomizer password(String password) {
      this.password = password;
      return this;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      UserDetailsRequestCustomizer delegate = new UserDetailsRequestCustomizer(createUser());
      delegate.customize(request, context);
    }

    /**
     * Creates a new {@link User}
     *
     * @return the {@link User} for the principal
     */
    private User createUser() {
      return new User(this.username, this.password, this.enabled, this.accountNonExpired,
              this.credentialsNonExpired, this.accountNonLocked, this.authorities);
    }

  }

  private static final class AnonymousRequestCustomizer extends SecurityContextRequestCustomizerSupport
          implements MockRequestCustomizer {

    private AuthenticationRequestCustomizer delegate = new AuthenticationRequestCustomizer(
            new AnonymousAuthenticationToken("key", "anonymous",
                    AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      this.delegate.customize(request, context);
    }

  }

  private static final class HttpBasicRequestCustomizer implements MockRequestCustomizer {

    private final String headerValue;

    private HttpBasicRequestCustomizer(String username, String password) {
      byte[] toEncode = (username + ":" + password).getBytes(StandardCharsets.UTF_8);
      this.headerValue = "Basic " + new String(Base64.getEncoder().encode(toEncode));
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      request.addHeader("Authorization", this.headerValue);
    }

  }

  /**
   * @author Jérôme Wacongne &lt;ch4mp&#64;c4-soft.com&gt;
   * @author Josh Cummings
   */
  public static final class JwtRequestCustomizer implements MockRequestCustomizer {

    private Jwt jwt;

    private Converter<Jwt, Collection<GrantedAuthority>> authoritiesConverter = new JwtGrantedAuthoritiesConverter();

    private JwtRequestCustomizer() {
      this.jwt((jwt) -> { });
    }

    /**
     * Use the given {@link Jwt.Builder} {@link Consumer} to configure the underlying
     * {@link Jwt}
     *
     * This method first creates a default {@link Jwt.Builder} instance with default
     * values for the {@code alg}, {@code sub}, and {@code scope} claims. The
     * {@link Consumer} can then modify these or provide additional configuration.
     * <p>
     * Calling {@link SecurityMockMvcRequestCustomizers#jwt()} is the equivalent of
     * calling {@code SecurityMockMvcRequestCustomizers.jwt().jwt(() -> {})}.
     *
     * @param jwtBuilderConsumer For configuring the underlying {@link Jwt}
     * @return the {@link JwtRequestCustomizer} for additional customization
     */
    public JwtRequestCustomizer jwt(Consumer<Jwt.Builder> jwtBuilderConsumer) {
      Jwt.Builder jwtBuilder = Jwt.withTokenValue("token")
              .header("alg", "none")
              .claim(JwtClaimNames.SUB, "user")
              .claim("scope", "read");
      jwtBuilderConsumer.accept(jwtBuilder);
      this.jwt = jwtBuilder.build();
      return this;
    }

    /**
     * Use the given {@link Jwt}
     *
     * @param jwt The {@link Jwt} to use
     * @return the {@link JwtRequestCustomizer} for additional customization
     */
    public JwtRequestCustomizer jwt(Jwt jwt) {
      this.jwt = jwt;
      return this;
    }

    /**
     * Use the provided authorities in the token
     *
     * @param authorities the authorities to use
     * @return the {@link JwtRequestCustomizer} for further configuration
     */
    public JwtRequestCustomizer authorities(Collection<GrantedAuthority> authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authoritiesConverter = (jwt) -> authorities;
      return this;
    }

    /**
     * Use the provided authorities in the token
     *
     * @param authorities the authorities to use
     * @return the {@link JwtRequestCustomizer} for further configuration
     */
    public JwtRequestCustomizer authorities(GrantedAuthority... authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authoritiesConverter = (jwt) -> Arrays.asList(authorities);
      return this;
    }

    /**
     * Provides the configured {@link Jwt} so that custom authorities can be derived
     * from it
     *
     * @param authoritiesConverter the conversion strategy from {@link Jwt} to a
     * {@link Collection} of {@link GrantedAuthority}s
     * @return the {@link JwtRequestCustomizer} for further configuration
     */
    public JwtRequestCustomizer authorities(Converter<Jwt, Collection<GrantedAuthority>> authoritiesConverter) {
      Assert.notNull(authoritiesConverter, "authoritiesConverter is required");
      this.authoritiesConverter = authoritiesConverter;
      return this;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      CsrfFilter.skipRequest(request);
      JwtAuthenticationToken token = new JwtAuthenticationToken(this.jwt,
              this.authoritiesConverter.convert(this.jwt));
      new AuthenticationRequestCustomizer(token).customize(request, context);
    }

  }

  /**
   * @author Josh Cummings
   */
  public static final class OpaqueTokenRequestCustomizer implements MockRequestCustomizer {

    private Supplier<Map<String, Object>> attributes = this::defaultAttributes;

    private Supplier<Collection<GrantedAuthority>> authorities = this::defaultAuthorities;

    private Supplier<OAuth2AuthenticatedPrincipal> principal = this::defaultPrincipal;

    private OpaqueTokenRequestCustomizer() {
    }

    /**
     * Mutate the attributes using the given {@link Consumer}
     *
     * @param attributesConsumer The {@link Consumer} for mutating the {@code Map} of
     * attributes
     * @return the {@link OpaqueTokenRequestCustomizer} for further configuration
     */
    public OpaqueTokenRequestCustomizer attributes(Consumer<Map<String, Object>> attributesConsumer) {
      Assert.notNull(attributesConsumer, "attributesConsumer is required");
      this.attributes = () -> {
        Map<String, Object> attributes = defaultAttributes();
        attributesConsumer.accept(attributes);
        return attributes;
      };
      this.principal = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided authorities in the resulting principal
     *
     * @param authorities the authorities to use
     * @return the {@link OpaqueTokenRequestCustomizer} for further configuration
     */
    public OpaqueTokenRequestCustomizer authorities(Collection<GrantedAuthority> authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authorities = () -> authorities;
      this.principal = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided authorities in the resulting principal
     *
     * @param authorities the authorities to use
     * @return the {@link OpaqueTokenRequestCustomizer} for further configuration
     */
    public OpaqueTokenRequestCustomizer authorities(GrantedAuthority... authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authorities = () -> Arrays.asList(authorities);
      this.principal = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided principal
     *
     * @param principal the principal to use
     * @return the {@link OpaqueTokenRequestCustomizer} for further configuration
     */
    public OpaqueTokenRequestCustomizer principal(OAuth2AuthenticatedPrincipal principal) {
      Assert.notNull(principal, "principal is required");
      this.principal = () -> principal;
      return this;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      CsrfFilter.skipRequest(request);
      OAuth2AuthenticatedPrincipal principal = this.principal.get();
      OAuth2AccessToken accessToken = getOAuth2AccessToken(principal);
      BearerTokenAuthentication token = new BearerTokenAuthentication(principal, accessToken, principal.getAuthorities());
      new AuthenticationRequestCustomizer(token).customize(request, context);
    }

    private Map<String, Object> defaultAttributes() {
      Map<String, Object> attributes = new HashMap<>();
      attributes.put(OAuth2TokenIntrospectionClaimNames.SUB, "user");
      attributes.put(OAuth2TokenIntrospectionClaimNames.SCOPE, "read");
      return attributes;
    }

    private Collection<GrantedAuthority> defaultAuthorities() {
      Map<String, Object> attributes = this.attributes.get();
      Object scope = attributes.get(OAuth2TokenIntrospectionClaimNames.SCOPE);
      if (scope == null) {
        return Collections.emptyList();
      }
      if (scope instanceof Collection) {
        return getAuthorities((Collection) scope);
      }
      String scopes = scope.toString();
      if (!StringUtils.hasText(scopes)) {
        return Collections.emptyList();
      }
      return getAuthorities(Arrays.asList(scopes.split(" ")));
    }

    private OAuth2AuthenticatedPrincipal defaultPrincipal() {
      return new OAuth2IntrospectionAuthenticatedPrincipal(this.attributes.get(), this.authorities.get());
    }

    private Collection<GrantedAuthority> getAuthorities(Collection<?> scopes) {
      return scopes.stream()
              .map((scope) -> new SimpleGrantedAuthority("SCOPE_" + scope))
              .collect(Collectors.toList());
    }

    private OAuth2AccessToken getOAuth2AccessToken(OAuth2AuthenticatedPrincipal principal) {
      Instant expiresAt = getInstant(principal.getAttributes(), "exp");
      Instant issuedAt = getInstant(principal.getAttributes(), "iat");
      return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "token", issuedAt, expiresAt);
    }

    private @Nullable Instant getInstant(Map<String, Object> attributes, String name) {
      Object value = attributes.get(name);
      if (value == null) {
        return null;
      }
      if (value instanceof Instant) {
        return (Instant) value;
      }
      throw new IllegalArgumentException(name + " attribute must be of type Instant");
    }

  }

  /**
   * @author Josh Cummings
   */
  public static final class OAuth2LoginRequestCustomizer implements MockRequestCustomizer {

    private final String nameAttributeKey = "sub";

    private ClientRegistration clientRegistration;

    private OAuth2AccessToken accessToken;

    private Supplier<Collection<GrantedAuthority>> authorities = this::defaultAuthorities;

    private Supplier<Map<String, Object>> attributes = this::defaultAttributes;

    private Supplier<OAuth2User> oauth2User = this::defaultPrincipal;

    private OAuth2LoginRequestCustomizer(OAuth2AccessToken accessToken) {
      this.accessToken = accessToken;
      this.clientRegistration = clientRegistrationBuilder().build();
    }

    /**
     * Use the provided authorities in the {@link Authentication}
     *
     * @param authorities the authorities to use
     * @return the {@link OAuth2LoginRequestCustomizer} for further configuration
     */
    public OAuth2LoginRequestCustomizer authorities(Collection<GrantedAuthority> authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authorities = () -> authorities;
      this.oauth2User = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided authorities in the {@link Authentication}
     *
     * @param authorities the authorities to use
     * @return the {@link OAuth2LoginRequestCustomizer} for further configuration
     */
    public OAuth2LoginRequestCustomizer authorities(GrantedAuthority... authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authorities = () -> Arrays.asList(authorities);
      this.oauth2User = this::defaultPrincipal;
      return this;
    }

    /**
     * Mutate the attributes using the given {@link Consumer}
     *
     * @param attributesConsumer The {@link Consumer} for mutating the {@code Map} of
     * attributes
     * @return the {@link OAuth2LoginRequestCustomizer} for further configuration
     */
    public OAuth2LoginRequestCustomizer attributes(Consumer<Map<String, Object>> attributesConsumer) {
      Assert.notNull(attributesConsumer, "attributesConsumer is required");
      this.attributes = () -> {
        Map<String, Object> attributes = defaultAttributes();
        attributesConsumer.accept(attributes);
        return attributes;
      };
      this.oauth2User = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided {@link OAuth2User} as the authenticated user.
     *
     * @param oauth2User the {@link OAuth2User} to use
     * @return the {@link OAuth2LoginRequestCustomizer} for further configuration
     */
    public OAuth2LoginRequestCustomizer oauth2User(OAuth2User oauth2User) {
      this.oauth2User = () -> oauth2User;
      return this;
    }

    /**
     * Use the provided {@link ClientRegistration} as the client to authorize.
     * <p>
     * The supplied {@link ClientRegistration} will be registered into an
     * {@link OAuth2AuthorizedClientRepository}.
     *
     * @param clientRegistration the {@link ClientRegistration} to use
     * @return the {@link OAuth2LoginRequestCustomizer} for further configuration
     */
    public OAuth2LoginRequestCustomizer clientRegistration(ClientRegistration clientRegistration) {
      this.clientRegistration = clientRegistration;
      return this;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      OAuth2User oauth2User = this.oauth2User.get();
      OAuth2AuthenticationToken token = new OAuth2AuthenticationToken(oauth2User, oauth2User.getAuthorities(),
              this.clientRegistration.getRegistrationId());
      new AuthenticationRequestCustomizer(token).customize(request, context);
      new OAuth2ClientRequestCustomizer().clientRegistration(this.clientRegistration)
              .principalName(oauth2User.getName())
              .accessToken(this.accessToken)
              .customize(request, context);
    }

    private ClientRegistration.Builder clientRegistrationBuilder() {
      return ClientRegistration.withRegistrationId("test")
              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
              .redirectUri("https://client.example.com")
              .clientId("test-client")
              .authorizationUri("https://authorize-uri.example.org")
              .tokenUri("https://token-uri.example.org");
    }

    private Collection<GrantedAuthority> defaultAuthorities() {
      Set<GrantedAuthority> authorities = new LinkedHashSet<>();
      authorities.add(new OAuth2UserAuthority(this.attributes.get(), this.nameAttributeKey));
      for (String authority : this.accessToken.getScopes()) {
        authorities.add(new SimpleGrantedAuthority("SCOPE_" + authority));
      }
      return authorities;
    }

    private Map<String, Object> defaultAttributes() {
      Map<String, Object> attributes = new HashMap<>();
      attributes.put(this.nameAttributeKey, "user");
      return attributes;
    }

    private OAuth2User defaultPrincipal() {
      return new DefaultOAuth2User(this.authorities.get(), this.attributes.get(), this.nameAttributeKey);
    }

  }

  /**
   * @author Josh Cummings
   */
  public static final class OidcLoginRequestCustomizer implements MockRequestCustomizer {

    private final OAuth2AccessToken accessToken;

    private ClientRegistration clientRegistration;

    private @Nullable OidcIdToken idToken;

    @SuppressWarnings("NullAway.Init")
    private OidcUserInfo userInfo;

    private Supplier<OidcUser> oidcUser = this::defaultPrincipal;

    private @Nullable Collection<GrantedAuthority> authorities;

    private OidcLoginRequestCustomizer(OAuth2AccessToken accessToken) {
      this.accessToken = accessToken;
      this.clientRegistration = clientRegistrationBuilder().build();
    }

    /**
     * Use the provided authorities in the {@link Authentication}
     *
     * @param authorities the authorities to use
     * @return the {@link OidcLoginRequestCustomizer} for further configuration
     */
    public OidcLoginRequestCustomizer authorities(Collection<GrantedAuthority> authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authorities = authorities;
      this.oidcUser = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided authorities in the {@link Authentication}
     *
     * @param authorities the authorities to use
     * @return the {@link OidcLoginRequestCustomizer} for further configuration
     */
    public OidcLoginRequestCustomizer authorities(GrantedAuthority... authorities) {
      Assert.notNull(authorities, "authorities is required");
      this.authorities = Arrays.asList(authorities);
      this.oidcUser = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided {@link OidcIdToken} when constructing the authenticated user
     *
     * @param idTokenBuilderConsumer a {@link Consumer} of a
     * {@link OidcIdToken.Builder}
     * @return the {@link OidcLoginRequestCustomizer} for further configuration
     */
    public OidcLoginRequestCustomizer idToken(Consumer<OidcIdToken.Builder> idTokenBuilderConsumer) {
      OidcIdToken.Builder builder = OidcIdToken.withTokenValue("id-token");
      builder.subject("user");
      idTokenBuilderConsumer.accept(builder);
      this.idToken = builder.build();
      this.oidcUser = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided {@link OidcUserInfo} when constructing the authenticated user
     *
     * @param userInfoBuilderConsumer a {@link Consumer} of a
     * {@link OidcUserInfo.Builder}
     * @return the {@link OidcLoginRequestCustomizer} for further configuration
     */
    public OidcLoginRequestCustomizer userInfoToken(Consumer<OidcUserInfo.Builder> userInfoBuilderConsumer) {
      OidcUserInfo.Builder builder = OidcUserInfo.builder();
      userInfoBuilderConsumer.accept(builder);
      this.userInfo = builder.build();
      this.oidcUser = this::defaultPrincipal;
      return this;
    }

    /**
     * Use the provided {@link OidcUser} as the authenticated user.
     *
     * @param oidcUser the {@link OidcUser} to use
     * @return the {@link OidcLoginRequestCustomizer} for further configuration
     */
    public OidcLoginRequestCustomizer oidcUser(OidcUser oidcUser) {
      this.oidcUser = () -> oidcUser;
      return this;
    }

    /**
     * Use the provided {@link ClientRegistration} as the client to authorize.
     * <p>
     * The supplied {@link ClientRegistration} will be registered into an
     * {@link HttpSessionOAuth2AuthorizedClientRepository}.
     *
     * @param clientRegistration the {@link ClientRegistration} to use
     * @return the {@link OidcLoginRequestCustomizer} for further configuration
     */
    public OidcLoginRequestCustomizer clientRegistration(ClientRegistration clientRegistration) {
      this.clientRegistration = clientRegistration;
      return this;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      OidcUser oidcUser = this.oidcUser.get();
      new OAuth2LoginRequestCustomizer(this.accessToken).oauth2User(oidcUser)
              .clientRegistration(this.clientRegistration)
              .customize(request, context);
    }

    private ClientRegistration.Builder clientRegistrationBuilder() {
      return ClientRegistration.withRegistrationId("test")
              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
              .redirectUri("https://client.example.com")
              .clientId("test-client")
              .authorizationUri("https://authorize-uri.example.org")
              .tokenUri("https://token-uri.example.org");
    }

    private Collection<GrantedAuthority> getAuthorities() {
      if (this.authorities != null) {
        return this.authorities;
      }
      Set<GrantedAuthority> authorities = new LinkedHashSet<>();
      authorities.add(new OidcUserAuthority(getOidcIdToken(), getOidcUserInfo()));
      for (String authority : this.accessToken.getScopes()) {
        authorities.add(new SimpleGrantedAuthority("SCOPE_" + authority));
      }
      return authorities;
    }

    private OidcIdToken getOidcIdToken() {
      if (this.idToken != null) {
        return this.idToken;
      }
      return new OidcIdToken("id-token", null, null, Collections.singletonMap(IdTokenClaimNames.SUB, "user"));
    }

    private OidcUserInfo getOidcUserInfo() {
      return this.userInfo;
    }

    private OidcUser defaultPrincipal() {
      return new DefaultOidcUser(getAuthorities(), getOidcIdToken(), this.userInfo);
    }

  }

  /**
   * @author Josh Cummings
   */
  public static final class OAuth2ClientRequestCustomizer implements MockRequestCustomizer {

    private String registrationId = "test";

    private @Nullable ClientRegistration clientRegistration;

    private String principalName = "user";

    private OAuth2AccessToken accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
            "access-token", null, null, Collections.singleton("read"));

    private OAuth2ClientRequestCustomizer() {
    }

    private OAuth2ClientRequestCustomizer(String registrationId) {
      this.registrationId = registrationId;
      clientRegistration((c) -> {
      });
    }

    /**
     * Use this {@link ClientRegistration}
     *
     * @return the {@link OAuth2ClientRequestCustomizer} for further configuration
     */
    public OAuth2ClientRequestCustomizer clientRegistration(ClientRegistration clientRegistration) {
      this.clientRegistration = clientRegistration;
      return this;
    }

    /**
     * Use this {@link Consumer} to configure a {@link ClientRegistration}
     *
     * @param clientRegistrationConfigurer the {@link ClientRegistration} configurer
     * @return the {@link OAuth2ClientRequestCustomizer} for further configuration
     */
    public OAuth2ClientRequestCustomizer clientRegistration(Consumer<ClientRegistration.Builder> clientRegistrationConfigurer) {
      ClientRegistration.Builder builder = clientRegistrationBuilder();
      clientRegistrationConfigurer.accept(builder);
      this.clientRegistration = builder.build();
      return this;
    }

    /**
     * Use this as the resource owner's principal name
     *
     * @param principalName the resource owner's principal name
     * @return the {@link OAuth2ClientRequestCustomizer} for further configuration
     */
    public OAuth2ClientRequestCustomizer principalName(String principalName) {
      Assert.notNull(principalName, "principalName is required");
      this.principalName = principalName;
      return this;
    }

    /**
     * Use this {@link OAuth2AccessToken}
     *
     * @param accessToken the {@link OAuth2AccessToken} to use
     * @return the {@link OAuth2ClientRequestCustomizer} for further configuration
     */
    public OAuth2ClientRequestCustomizer accessToken(OAuth2AccessToken accessToken) {
      this.accessToken = accessToken;
      return this;
    }

    @Override
    public void customize(MockRequest request, MockServerHttpExchange context) {
      if (this.clientRegistration == null) {
        throw new IllegalArgumentException(
                "Please specify a ClientRegistration via one " + "of the clientRegistration methods");
      }
      OAuth2AuthorizedClient client = new OAuth2AuthorizedClient(this.clientRegistration, this.principalName, this.accessToken);
      OAuth2AuthorizedClientRepository authorizedClientRepository = OAuth2ClientMockTestUtils.getAuthorizedClientRepository(context);
      Assert.isTrue(authorizedClientRepository != null, "Could not find OAuth2AuthorizedClientRepository on the request");
      if (!(authorizedClientRepository instanceof TestOAuth2AuthorizedClientRepository)) {
        authorizedClientRepository = new TestOAuth2AuthorizedClientRepository(authorizedClientRepository);
        OAuth2ClientMockTestUtils.setAuthorizedClientRepository(context, authorizedClientRepository);
      }
      TestOAuth2AuthorizedClientRepository.enable(request);
      Authentication anonymousPrincipal = new AnonymousAuthenticationToken("anonymous", "anonymousUser",
              AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
      authorizedClientRepository.saveAuthorizedClient(client, anonymousPrincipal, context);
    }

    private ClientRegistration.Builder clientRegistrationBuilder() {
      return ClientRegistration.withRegistrationId(this.registrationId)
              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
              .redirectUri("https://client.example.com")
              .clientId("test-client")
              .clientSecret("test-secret")
              .authorizationUri("https://idp.example.org/oauth/authorize")
              .tokenUri("https://idp.example.org/oauth/token");
    }

    /**
     * Used to wrap the {@link OAuth2AuthorizedClientRepository} to provide support
     * for testing when the request is wrapped
     */
    private static final class TestOAuth2AuthorizedClientManager implements OAuth2AuthorizedClientManager {

      static final String ENABLED_ATTR_NAME = TestOAuth2AuthorizedClientManager.class.getName()
              .concat(".ENABLED");

      private final OAuth2AuthorizedClientManager delegate;

      private @Nullable OAuth2AuthorizedClientRepository authorizedClientRepository;

      TestOAuth2AuthorizedClientManager(OAuth2AuthorizedClientManager delegate) {
        this.delegate = delegate;
      }

      @Override
      public @Nullable OAuth2AuthorizedClient authorize(OAuth2AuthorizeRequest authorizeRequest) {
        ServerHttpExchange request = authorizeRequest.getAttribute(ServerHttpExchange.class.getName());
        if (request != null && isEnabled(request) && this.authorizedClientRepository != null) {
          return this.authorizedClientRepository.loadAuthorizedClient(
                  authorizeRequest.getClientRegistrationId(), authorizeRequest.getPrincipal(), request);
        }
        return this.delegate.authorize(authorizeRequest);
      }

      static void enable(ServerHttpExchange request) {
        request.setAttribute(ENABLED_ATTR_NAME, Boolean.TRUE);
      }

      boolean isEnabled(@Nullable ServerHttpExchange request) {
        return request != null && Boolean.TRUE.equals(request.getAttribute(ENABLED_ATTR_NAME));
      }

    }

    /**
     * Used to wrap the {@link OAuth2AuthorizedClientRepository} to provide support
     * for testing when the request is wrapped
     */
    static final class TestOAuth2AuthorizedClientRepository implements OAuth2AuthorizedClientRepository {

      static final String TOKEN_ATTR_NAME = TestOAuth2AuthorizedClientRepository.class.getName().concat(".TOKEN");

      static final String ENABLED_ATTR_NAME = TestOAuth2AuthorizedClientRepository.class.getName()
              .concat(".ENABLED");

      private final OAuth2AuthorizedClientRepository delegate;

      TestOAuth2AuthorizedClientRepository(OAuth2AuthorizedClientRepository delegate) {
        this.delegate = delegate;
      }

      @Override
      public <T extends OAuth2AuthorizedClient> @Nullable T loadAuthorizedClient(String clientRegistrationId, Authentication principal, ServerHttpExchange request) {
        if (isEnabled(request)) {
          return (T) request.getAttribute(TOKEN_ATTR_NAME);
        }
        return this.delegate.loadAuthorizedClient(clientRegistrationId, principal, request);
      }

      @Override
      public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal, ServerHttpExchange request) {
        if (isEnabled(request)) {
          request.setAttribute(TOKEN_ATTR_NAME, authorizedClient);
          return;
        }
        this.delegate.saveAuthorizedClient(authorizedClient, principal, request);
      }

      @Override
      public void removeAuthorizedClient(String clientRegistrationId, Authentication principal, ServerHttpExchange request) {
        if (isEnabled(request)) {
          request.removeAttribute(TOKEN_ATTR_NAME);
          return;
        }
        this.delegate.removeAuthorizedClient(clientRegistrationId, principal, request);
      }

      static void enable(AttributeAccessor request) {
        request.setAttribute(ENABLED_ATTR_NAME, Boolean.TRUE);
      }

      boolean isEnabled(ServerHttpExchange request) {
        return Boolean.TRUE.equals(request.getAttribute(ENABLED_ATTR_NAME));
      }

    }

    private static final class OAuth2ClientMockTestUtils {

      private static final OAuth2AuthorizedClientRepository DEFAULT_CLIENT_REPO = new HttpSessionOAuth2AuthorizedClientRepository();

      private OAuth2ClientMockTestUtils() {
      }

      /**
       * Gets the {@link OAuth2AuthorizedClientRepository} for the specified
       * {@link ServerHttpExchange}. If one is not found, one based off of
       * {@link HttpSessionOAuth2AuthorizedClientRepository} is used.
       *
       * @param request the {@link ServerHttpExchange} to obtain the
       * {@link OAuth2AuthorizedClientManager}
       * @return the {@link OAuth2AuthorizedClientManager} for the specified
       * {@link ServerHttpExchange}
       */
      static @Nullable OAuth2AuthorizedClientRepository getAuthorizedClientRepository(ServerHttpExchange request) {
        OAuth2AuthorizedClientManager manager = getOAuth2AuthorizedClientManager(request);
        if (manager == null) {
          return DEFAULT_CLIENT_REPO;
        }
        if (manager instanceof DefaultOAuth2AuthorizedClientManager) {
          return ReflectionTestUtils.getField(manager, "authorizedClientRepository");
        }
        if (manager instanceof TestOAuth2AuthorizedClientManager) {
          return ((TestOAuth2AuthorizedClientManager) manager).authorizedClientRepository;
        }
        return DEFAULT_CLIENT_REPO;
      }

      static void setAuthorizedClientRepository(ServerHttpExchange request, OAuth2AuthorizedClientRepository repository) {
        OAuth2AuthorizedClientManager manager = getOAuth2AuthorizedClientManager(request);
        if (manager == null) {
          return;
        }
        if (manager instanceof DefaultOAuth2AuthorizedClientManager) {
          ReflectionTestUtils.setField(manager, "authorizedClientRepository", repository);
          return;
        }
        if (!(manager instanceof TestOAuth2AuthorizedClientManager)) {
          manager = new TestOAuth2AuthorizedClientManager(manager);
          setOAuth2AuthorizedClientManager(request, manager);
        }
        TestOAuth2AuthorizedClientManager.enable(request);
        ((TestOAuth2AuthorizedClientManager) manager).authorizedClientRepository = repository;
      }

      static @Nullable OAuth2AuthorizedClientManager getOAuth2AuthorizedClientManager(ServerHttpExchange request) {
        OAuth2AuthorizedClientArgumentResolver resolver = findResolver(request, OAuth2AuthorizedClientArgumentResolver.class);
        if (resolver == null) {
          return null;
        }
        return ReflectionTestUtils.getField(resolver, "authorizedClientManager");
      }

      /**
       * Sets the {@link OAuth2AuthorizedClientManager} for the specified
       * {@link ServerHttpExchange}.
       *
       * @param request the {@link ServerHttpExchange} to obtain the
       * {@link OAuth2AuthorizedClientManager}
       * @param manager the {@link OAuth2AuthorizedClientManager} to set
       */
      static void setOAuth2AuthorizedClientManager(ServerHttpExchange request, OAuth2AuthorizedClientManager manager) {
        OAuth2AuthorizedClientArgumentResolver resolver = findResolver(request, OAuth2AuthorizedClientArgumentResolver.class);
        if (resolver == null) {
          return;
        }
        ReflectionTestUtils.setField(resolver, "authorizedClientManager", manager);
      }

      static <T extends ParameterResolvingStrategy> @Nullable T findResolver(ServerHttpExchange request, Class<T> resolverClass) {
        if (!ClassUtils.isPresent("infra.web.handler.method.RequestMappingHandlerAdapter")) {
          return null;
        }
        return WebMvcClasspathGuard.findResolver(request, resolverClass);
      }

      private static final class WebMvcClasspathGuard {

        static <T extends ParameterResolvingStrategy> @Nullable T findResolver(ServerHttpExchange request, Class<T> resolverClass) {
          ApplicationContext applicationContext = request.getApplicationContext();
          if (applicationContext != null) {
            ParameterResolvingRegistry registry = BeanFactoryUtils.find(applicationContext, ParameterResolvingRegistry.class);
            if (registry == null) {
              return null;
            }
            T strategy = registry.getCustomizedStrategies().get(resolverClass);
            if (strategy == null) {
              strategy = registry.getDefaultStrategies().get(resolverClass);
            }
            return strategy;
          }

          return null;
        }

      }

    }

  }

}
