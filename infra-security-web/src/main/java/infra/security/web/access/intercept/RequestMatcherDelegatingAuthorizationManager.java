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

package infra.security.web.access.intercept;

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authorization.AuthenticatedAuthorizationManager;
import infra.security.authorization.AuthorityAuthorizationManager;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.SingleResultAuthorizationManager;
import infra.security.core.Authentication;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.util.matcher.RequestMatcher.MatchResult;
import infra.security.web.util.matcher.RequestMatcherEntry;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthorizationManager} which delegates to a specific
 * {@link AuthorizationManager} based on a {@link RequestMatcher} evaluation.
 *
 * @author Evgeniy Cheban
 * @author Parikshit Dutta
 */
public final class RequestMatcherDelegatingAuthorizationManager implements AuthorizationManager<ServerHttpExchange> {

  private static final AuthorizationDecision DENY = new AuthorizationDecision(false);

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final List<RequestMatcherEntry<AuthorizationManager<? super RequestAuthorizationContext>>> mappings;

  private RequestMatcherDelegatingAuthorizationManager(List<RequestMatcherEntry<AuthorizationManager<? super RequestAuthorizationContext>>> mappings) {
    Assert.notEmpty(mappings, "mappings cannot be empty");
    this.mappings = mappings;
  }

  @Override
  public @Nullable AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication, ServerHttpExchange request) {
    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Authorizing {}", requestLine(request));
    }
    for (RequestMatcherEntry<AuthorizationManager<? super RequestAuthorizationContext>> mapping : this.mappings) {

      RequestMatcher matcher = mapping.getRequestMatcher();
      MatchResult matchResult = matcher.matcher(request);
      if (matchResult.isMatch()) {
        AuthorizationManager<? super RequestAuthorizationContext> manager = mapping.getEntry();
        if (this.logger.isTraceEnabled()) {
          this.logger.trace("Checking authorization on {} using {}", requestLine(request), manager);
        }
        return manager.authorize(authentication,
                new RequestAuthorizationContext(request, matchResult.getVariables()));
      }
    }
    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Denying request since did not find matching RequestMatcher");
    }
    return DENY;
  }

  private static String requestLine(ServerHttpExchange request) {
    return request.getMethod() + " " + UrlUtils.buildRequestUrl(request);
  }

  /**
   * Creates a builder for {@link RequestMatcherDelegatingAuthorizationManager}.
   *
   * @return the new {@link Builder} instance
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * A builder for {@link RequestMatcherDelegatingAuthorizationManager}.
   */
  public static final class Builder {

    private boolean anyRequestConfigured;

    private final List<RequestMatcherEntry<AuthorizationManager<? super RequestAuthorizationContext>>> mappings = new ArrayList<>();

    /**
     * Maps a {@link RequestMatcher} to an {@link AuthorizationManager}.
     *
     * @param matcher the {@link RequestMatcher} to use
     * @param manager the {@link AuthorizationManager} to use
     * @return the {@link Builder} for further customizations
     */
    public Builder add(RequestMatcher matcher, AuthorizationManager<? super RequestAuthorizationContext> manager) {
      Assert.state(!this.anyRequestConfigured, "Can't add mappings after anyRequest");
      Assert.notNull(matcher, "matcher is required");
      Assert.notNull(manager, "manager is required");
      this.mappings.add(new RequestMatcherEntry<>(matcher, manager));
      return this;
    }

    /**
     * Allows to configure the {@link RequestMatcher} to {@link AuthorizationManager}
     * mappings.
     *
     * @param mappingsConsumer used to configure the {@link RequestMatcher} to
     * {@link AuthorizationManager} mappings.
     * @return the {@link Builder} for further customizations
     */
    public Builder mappings(Consumer<List<RequestMatcherEntry<AuthorizationManager<? super RequestAuthorizationContext>>>> mappingsConsumer) {
      Assert.state(!this.anyRequestConfigured, "Can't configure mappings after anyRequest");
      Assert.notNull(mappingsConsumer, "mappingsConsumer is required");
      mappingsConsumer.accept(this.mappings);
      return this;
    }

    /**
     * Maps any request.
     *
     * @return the {@link AuthorizedUrl} for further customizations
     */
    public AuthorizedUrl anyRequest() {
      Assert.state(!this.anyRequestConfigured, "Can't configure anyRequest after itself");
      this.anyRequestConfigured = true;
      return new AuthorizedUrl(AnyRequestMatcher.INSTANCE);
    }

    /**
     * Maps {@link RequestMatcher}s to {@link AuthorizationManager}.
     *
     * @param matchers the {@link RequestMatcher}s to map
     * @return the {@link AuthorizedUrl} for further customizations
     */
    public AuthorizedUrl requestMatchers(RequestMatcher... matchers) {
      Assert.state(!this.anyRequestConfigured, "Can't configure requestMatchers after anyRequest");
      return new AuthorizedUrl(matchers);
    }

    /**
     * Creates a {@link RequestMatcherDelegatingAuthorizationManager} instance.
     *
     * @return the {@link RequestMatcherDelegatingAuthorizationManager} instance
     */
    public RequestMatcherDelegatingAuthorizationManager build() {
      return new RequestMatcherDelegatingAuthorizationManager(this.mappings);
    }

    /**
     * An object that allows configuring the {@link AuthorizationManager} for
     * {@link RequestMatcher}s.
     *
     * @author Evgeniy Cheban
     */
    public final class AuthorizedUrl {

      private final List<RequestMatcher> matchers;

      private AuthorizedUrl(RequestMatcher... matchers) {
        this(List.of(matchers));
      }

      private AuthorizedUrl(List<RequestMatcher> matchers) {
        this.matchers = matchers;
      }

      /**
       * Specify that URLs are allowed by anyone.
       *
       * @return the {@link Builder} for further customizations
       */
      public Builder permitAll() {
        return access(SingleResultAuthorizationManager.permitAll());
      }

      /**
       * Specify that URLs are not allowed by anyone.
       *
       * @return the {@link Builder} for further customizations
       */
      public Builder denyAll() {
        return access(SingleResultAuthorizationManager.denyAll());
      }

      /**
       * Specify that URLs are allowed by any authenticated user.
       *
       * @return the {@link Builder} for further customizations
       */
      public Builder authenticated() {
        return access(AuthenticatedAuthorizationManager.authenticated());
      }

      /**
       * Specify that URLs are allowed by users who have authenticated and were not
       * "remembered".
       *
       * @return the {@link Builder} for further customization
       */
      public Builder fullyAuthenticated() {
        return access(AuthenticatedAuthorizationManager.fullyAuthenticated());
      }

      /**
       * Specify that URLs are allowed by users that have been remembered.
       *
       * @return the {@link Builder} for further customization
       */
      public Builder rememberMe() {
        return access(AuthenticatedAuthorizationManager.rememberMe());
      }

      /**
       * Specify that URLs are allowed by anonymous users.
       *
       * @return the {@link Builder} for further customization
       */
      public Builder anonymous() {
        return access(AuthenticatedAuthorizationManager.anonymous());
      }

      /**
       * Specifies a user requires a role.
       *
       * @param role the role that should be required which is prepended with ROLE_
       * automatically (i.e. USER, ADMIN, etc). It should not start with ROLE_
       * @return {@link Builder} for further customizations
       */
      public Builder hasRole(String role) {
        return access(AuthorityAuthorizationManager.hasRole(role));
      }

      /**
       * Specifies that a user requires one of many roles.
       *
       * @param roles the roles that the user should have at least one of (i.e.
       * ADMIN, USER, etc). Each role should not start with ROLE_ since it is
       * automatically prepended already
       * @return the {@link Builder} for further customizations
       */
      public Builder hasAnyRole(String... roles) {
        return access(AuthorityAuthorizationManager.hasAnyRole(roles));
      }

      /**
       * Specifies a user requires an authority.
       *
       * @param authority the authority that should be required
       * @return the {@link Builder} for further customizations
       */
      public Builder hasAuthority(String authority) {
        return access(AuthorityAuthorizationManager.hasAuthority(authority));
      }

      /**
       * Specifies that a user requires one of many authorities.
       *
       * @param authorities the authorities that the user should have at least one
       * of (i.e. ROLE_USER, ROLE_ADMIN, etc)
       * @return the {@link Builder} for further customizations
       */
      public Builder hasAnyAuthority(String... authorities) {
        return access(AuthorityAuthorizationManager.hasAnyAuthority(authorities));
      }

      private Builder access(AuthorizationManager<RequestAuthorizationContext> manager) {
        for (RequestMatcher matcher : this.matchers) {
          Builder.this.mappings.add(new RequestMatcherEntry<>(matcher, manager));
        }
        return Builder.this;
      }

    }

  }

}
