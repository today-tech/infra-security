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

package infra.security.oauth2.server.authorization.client;

import org.jspecify.annotations.Nullable;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.context.annotation.ImportRuntimeHints;
import infra.core.ParameterizedTypeReference;
import infra.core.io.ClassPathResource;
import infra.jdbc.core.ArgumentPreparedStatementSetter;
import infra.jdbc.core.JdbcOperations;
import infra.jdbc.core.PreparedStatementSetter;
import infra.jdbc.core.RowMapper;
import infra.jdbc.core.SqlParameterValue;
import infra.util.Assert;
import infra.security.jackson.SecurityJacksonModules;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.server.authorization.settings.ClientSettings;
import infra.security.oauth2.server.authorization.settings.ConfigurationSettingNames;
import infra.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import infra.security.oauth2.server.authorization.settings.TokenSettings;
import infra.util.StringUtils;
import tools.jackson.databind.JacksonModule;
import tools.jackson.databind.json.JsonMapper;

/**
 * A JDBC implementation of a {@link RegisteredClientRepository} that uses a
 * {@link JdbcOperations} for {@link RegisteredClient} persistence.
 *
 * <p>
 * <b>IMPORTANT:</b> This {@code RegisteredClientRepository} depends on the table
 * definition described in
 * "classpath:infra/security/oauth2/server/authorization/client/oauth2-registered-client-schema.sql"
 * and therefore MUST be defined in the database schema.
 *
 * <p>
 * <b>NOTE:</b> This {@code RegisteredClientRepository} is a simplified JDBC
 * implementation that MAY be used in a production environment. However, it does have
 * limitations as it likely won't perform well in an environment requiring high
 * throughput. The expectation is that the consuming application will provide their own
 * implementation of {@code RegisteredClientRepository} that meets the performance
 * requirements for its deployment environment.
 *
 * @author Rafal Lewczuk
 * @author Joe Grandja
 * @author Ovidiu Popa
 * @author Josh Long
 * @see RegisteredClientRepository
 * @see RegisteredClient
 * @see JdbcOperations
 * @see RowMapper
 */
@ImportRuntimeHints(JdbcRegisteredClientRepository.JdbcRegisteredClientRepositoryRuntimeHintsRegistrar.class)
public class JdbcRegisteredClientRepository implements RegisteredClientRepository {

  // @formatter:off
	private static final String COLUMN_NAMES = "id, "
			+ "client_id, "
			+ "client_id_issued_at, "
			+ "client_secret, "
			+ "client_secret_expires_at, "
			+ "client_name, "
			+ "client_authentication_methods, "
			+ "authorization_grant_types, "
			+ "redirect_uris, "
			+ "post_logout_redirect_uris, "
			+ "scopes, "
			+ "client_settings,"
			+ "token_settings";
	// @formatter:on

  private static final String TABLE_NAME = "oauth2_registered_client";

  private static final String PK_FILTER = "id = ?";

  private static final String LOAD_REGISTERED_CLIENT_SQL = "SELECT " + COLUMN_NAMES + " FROM " + TABLE_NAME
          + " WHERE ";

  // @formatter:off
	private static final String INSERT_REGISTERED_CLIENT_SQL = "INSERT INTO " + TABLE_NAME
			+ "(" + COLUMN_NAMES + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
	// @formatter:on

  // @formatter:off
	private static final String UPDATE_REGISTERED_CLIENT_SQL = "UPDATE " + TABLE_NAME
			+ " SET client_secret = ?, client_secret_expires_at = ?, client_name = ?, client_authentication_methods = ?,"
			+ " authorization_grant_types = ?, redirect_uris = ?, post_logout_redirect_uris = ?, scopes = ?,"
			+ " client_settings = ?, token_settings = ?"
			+ " WHERE " + PK_FILTER;
	// @formatter:on

  private static final String COUNT_REGISTERED_CLIENT_SQL = "SELECT COUNT(*) FROM " + TABLE_NAME + " WHERE ";

  private final JdbcOperations jdbcOperations;

  private RowMapper<RegisteredClient> registeredClientRowMapper;

  private Function<RegisteredClient, List<SqlParameterValue>> registeredClientParametersMapper;

  /**
   * Constructs a {@code JdbcRegisteredClientRepository} using the provided parameters.
   *
   * @param jdbcOperations the JDBC operations
   */
  public JdbcRegisteredClientRepository(JdbcOperations jdbcOperations) {
    Assert.notNull(jdbcOperations, "jdbcOperations is required");
    this.jdbcOperations = jdbcOperations;
    this.registeredClientRowMapper = new JsonMapperRegisteredClientRowMapper();
    this.registeredClientParametersMapper = new JsonMapperRegisteredClientParametersMapper();
  }

  @Override
  public void save(RegisteredClient registeredClient) {
    Assert.notNull(registeredClient, "registeredClient is required");
    RegisteredClient existingRegisteredClient = findBy(PK_FILTER, registeredClient.getId());
    if (existingRegisteredClient != null) {
      updateRegisteredClient(registeredClient);
    }
    else {
      insertRegisteredClient(registeredClient);
    }
  }

  private void updateRegisteredClient(RegisteredClient registeredClient) {
    List<SqlParameterValue> parameters = new ArrayList<>(
            this.registeredClientParametersMapper.apply(registeredClient));
    SqlParameterValue id = parameters.remove(0);
    parameters.remove(0); // remove client_id
    parameters.remove(0); // remove client_id_issued_at
    parameters.add(id);
    PreparedStatementSetter pss = new ArgumentPreparedStatementSetter(parameters.toArray());
    this.jdbcOperations.update(UPDATE_REGISTERED_CLIENT_SQL, pss);
  }

  private void insertRegisteredClient(RegisteredClient registeredClient) {
    assertUniqueIdentifiers(registeredClient);
    List<SqlParameterValue> parameters = this.registeredClientParametersMapper.apply(registeredClient);
    PreparedStatementSetter pss = new ArgumentPreparedStatementSetter(parameters.toArray());
    this.jdbcOperations.update(INSERT_REGISTERED_CLIENT_SQL, pss);
  }

  private void assertUniqueIdentifiers(RegisteredClient registeredClient) {
    Integer count = this.jdbcOperations.queryForObject(COUNT_REGISTERED_CLIENT_SQL + "client_id = ?", Integer.class,
            registeredClient.getClientId());
    if (count != null && count > 0) {
      throw new IllegalArgumentException("Registered client must be unique. "
              + "Found duplicate client identifier: " + registeredClient.getClientId());
    }
    if (StringUtils.hasText(registeredClient.getClientSecret())) {
      count = this.jdbcOperations.queryForObject(COUNT_REGISTERED_CLIENT_SQL + "client_secret = ?", Integer.class,
              registeredClient.getClientSecret());
      if (count != null && count > 0) {
        throw new IllegalArgumentException("Registered client must be unique. "
                + "Found duplicate client secret for identifier: " + registeredClient.getId());
      }
    }
  }

  @Override
  public @Nullable RegisteredClient findById(String id) {
    Assert.hasText(id, "id cannot be empty");
    return findBy("id = ?", id);
  }

  @Override
  public @Nullable RegisteredClient findByClientId(String clientId) {
    Assert.hasText(clientId, "clientId cannot be empty");
    return findBy("client_id = ?", clientId);
  }

  private @Nullable RegisteredClient findBy(String filter, Object... args) {
    List<RegisteredClient> result = this.jdbcOperations.query(LOAD_REGISTERED_CLIENT_SQL + filter,
            this.registeredClientRowMapper, args);
    return !result.isEmpty() ? result.get(0) : null;
  }

  /**
   * Sets the {@link RowMapper} used for mapping the current row in
   * {@code java.sql.ResultSet} to {@link RegisteredClient}. The default is
   * {@link JsonMapperRegisteredClientRowMapper}.
   *
   * @param registeredClientRowMapper the {@link RowMapper} used for mapping the current
   * row in {@code ResultSet} to {@link RegisteredClient}
   */
  public final void setRegisteredClientRowMapper(RowMapper<RegisteredClient> registeredClientRowMapper) {
    Assert.notNull(registeredClientRowMapper, "registeredClientRowMapper is required");
    this.registeredClientRowMapper = registeredClientRowMapper;
  }

  /**
   * Sets the {@code Function} used for mapping {@link RegisteredClient} to a
   * {@code List} of {@link SqlParameterValue}. The default is
   * {@link JsonMapperRegisteredClientParametersMapper}.
   *
   * @param registeredClientParametersMapper the {@code Function} used for mapping
   * {@link RegisteredClient} to a {@code List} of {@link SqlParameterValue}
   */
  public final void setRegisteredClientParametersMapper(
          Function<RegisteredClient, List<SqlParameterValue>> registeredClientParametersMapper) {
    Assert.notNull(registeredClientParametersMapper, "registeredClientParametersMapper is required");
    this.registeredClientParametersMapper = registeredClientParametersMapper;
  }

  protected final JdbcOperations getJdbcOperations() {
    return this.jdbcOperations;
  }

  protected final RowMapper<RegisteredClient> getRegisteredClientRowMapper() {
    return this.registeredClientRowMapper;
  }

  protected final Function<RegisteredClient, List<SqlParameterValue>> getRegisteredClientParametersMapper() {
    return this.registeredClientParametersMapper;
  }

  /**
   * The default {@link RowMapper} that maps the current row in
   * {@code java.sql.ResultSet} to {@link RegisteredClient} using Jackson 3's
   * {@link JsonMapper}.
   *
   * @author Joe Grandja
   */
  public static class JsonMapperRegisteredClientRowMapper extends AbstractRegisteredClientRowMapper {

    private final JsonMapper jsonMapper;

    public JsonMapperRegisteredClientRowMapper() {
      this(Jackson3.createJsonMapper());
    }

    public JsonMapperRegisteredClientRowMapper(JsonMapper jsonMapper) {
      Assert.notNull(jsonMapper, "jsonMapper is required");
      this.jsonMapper = jsonMapper;
    }

    @Override
    Map<String, Object> readValue(String data) {
      final ParameterizedTypeReference<Map<String, Object>> typeReference = new ParameterizedTypeReference<>() {
      };
      tools.jackson.databind.JavaType javaType = this.jsonMapper.getTypeFactory()
              .constructType(typeReference.getType());
      return this.jsonMapper.readValue(data, javaType);
    }

  }

  /**
   * The base {@link RowMapper} that maps the current row in {@code java.sql.ResultSet}
   * to {@link RegisteredClient}.
   */
  private abstract static class AbstractRegisteredClientRowMapper implements RowMapper<RegisteredClient> {

    private AbstractRegisteredClientRowMapper() {
    }

    @Override
    public RegisteredClient mapRow(ResultSet rs, int rowNum) throws SQLException {
      Timestamp clientIdIssuedAt = rs.getTimestamp("client_id_issued_at");
      Timestamp clientSecretExpiresAt = rs.getTimestamp("client_secret_expires_at");
      Set<String> clientAuthenticationMethods = StringUtils
              .commaDelimitedListToSet(rs.getString("client_authentication_methods"));
      Set<String> authorizationGrantTypes = StringUtils
              .commaDelimitedListToSet(rs.getString("authorization_grant_types"));
      Set<String> redirectUris = StringUtils.commaDelimitedListToSet(rs.getString("redirect_uris"));
      Set<String> postLogoutRedirectUris = StringUtils
              .commaDelimitedListToSet(rs.getString("post_logout_redirect_uris"));
      Set<String> clientScopes = StringUtils.commaDelimitedListToSet(rs.getString("scopes"));

      // @formatter:off
			RegisteredClient.Builder builder = RegisteredClient.withId(rs.getString("id"))
					.clientId(rs.getString("client_id"));
			if (clientIdIssuedAt != null) {
				builder.clientIdIssuedAt(clientIdIssuedAt.toInstant());
			}
			builder.clientSecret(rs.getString("client_secret"));
			if (clientSecretExpiresAt != null) {
				builder.clientSecretExpiresAt(clientSecretExpiresAt.toInstant());
			}
			builder
					.clientName(rs.getString("client_name"))
					.clientAuthenticationMethods((authenticationMethods) ->
							clientAuthenticationMethods.forEach((authenticationMethod) ->
									authenticationMethods.add(resolveClientAuthenticationMethod(authenticationMethod))))
					.authorizationGrantTypes((grantTypes) ->
							authorizationGrantTypes.forEach((grantType) ->
									grantTypes.add(resolveAuthorizationGrantType(grantType))))
					.redirectUris((uris) -> uris.addAll(redirectUris))
					.postLogoutRedirectUris((uris) -> uris.addAll(postLogoutRedirectUris))
					.scopes((scopes) -> scopes.addAll(clientScopes));
			// @formatter:on

      Map<String, Object> clientSettingsMap = parseMap(rs.getString("client_settings"));
      builder.clientSettings(ClientSettings.withSettings(clientSettingsMap).build());

      Map<String, Object> tokenSettingsMap = parseMap(rs.getString("token_settings"));
      TokenSettings.Builder tokenSettingsBuilder = TokenSettings.withSettings(tokenSettingsMap);
      if (!tokenSettingsMap.containsKey(ConfigurationSettingNames.Token.ACCESS_TOKEN_FORMAT)) {
        tokenSettingsBuilder.accessTokenFormat(OAuth2TokenFormat.SELF_CONTAINED);
      }
      builder.tokenSettings(tokenSettingsBuilder.build());

      return builder.build();
    }

    private Map<String, Object> parseMap(String data) {
      try {
        return readValue(data);
      }
      catch (Exception ex) {
        throw new IllegalArgumentException(ex.getMessage(), ex);
      }
    }

    abstract Map<String, Object> readValue(String data) throws Exception;

    private static AuthorizationGrantType resolveAuthorizationGrantType(String authorizationGrantType) {
      if (AuthorizationGrantType.AUTHORIZATION_CODE.getValue().equals(authorizationGrantType)) {
        return AuthorizationGrantType.AUTHORIZATION_CODE;
      }
      else if (AuthorizationGrantType.CLIENT_CREDENTIALS.getValue().equals(authorizationGrantType)) {
        return AuthorizationGrantType.CLIENT_CREDENTIALS;
      }
      else if (AuthorizationGrantType.REFRESH_TOKEN.getValue().equals(authorizationGrantType)) {
        return AuthorizationGrantType.REFRESH_TOKEN;
      }
      // Custom authorization grant type
      return new AuthorizationGrantType(authorizationGrantType);
    }

    private static ClientAuthenticationMethod resolveClientAuthenticationMethod(String clientAuthenticationMethod) {
      if (ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue().equals(clientAuthenticationMethod)) {
        return ClientAuthenticationMethod.CLIENT_SECRET_BASIC;
      }
      else if (ClientAuthenticationMethod.CLIENT_SECRET_POST.getValue().equals(clientAuthenticationMethod)) {
        return ClientAuthenticationMethod.CLIENT_SECRET_POST;
      }
      else if (ClientAuthenticationMethod.NONE.getValue().equals(clientAuthenticationMethod)) {
        return ClientAuthenticationMethod.NONE;
      }
      // Custom client authentication method
      return new ClientAuthenticationMethod(clientAuthenticationMethod);
    }

  }

  /**
   * The default {@code Function} that maps {@link RegisteredClient} to a {@code List}
   * of {@link SqlParameterValue} using an instance of Jackson 3's {@link JsonMapper}.
   */
  public static class JsonMapperRegisteredClientParametersMapper extends AbstractRegisteredClientParametersMapper {

    private final JsonMapper jsonMapper;

    public JsonMapperRegisteredClientParametersMapper() {
      this(Jackson3.createJsonMapper());
    }

    public JsonMapperRegisteredClientParametersMapper(JsonMapper jsonMapper) {
      Assert.notNull(jsonMapper, "jsonMapper is required");
      this.jsonMapper = jsonMapper;
    }

    @Override
    String writeValueAsString(Map<String, Object> data) throws Exception {
      return this.jsonMapper.writeValueAsString(data);
    }

  }

  /**
   * The base {@code Function} that maps {@link RegisteredClient} to a {@code List} of
   * {@link SqlParameterValue}.
   */
  private abstract static class AbstractRegisteredClientParametersMapper
          implements Function<RegisteredClient, List<SqlParameterValue>> {

    private AbstractRegisteredClientParametersMapper() {
    }

    @Override
    public List<SqlParameterValue> apply(RegisteredClient registeredClient) {
      Timestamp clientIdIssuedAt = (registeredClient.getClientIdIssuedAt() != null)
              ? Timestamp.from(registeredClient.getClientIdIssuedAt()) : Timestamp.from(Instant.now());

      Timestamp clientSecretExpiresAt = (registeredClient.getClientSecretExpiresAt() != null)
              ? Timestamp.from(registeredClient.getClientSecretExpiresAt()) : null;

      List<String> clientAuthenticationMethods = new ArrayList<>(
              registeredClient.getClientAuthenticationMethods().size());
      registeredClient.getClientAuthenticationMethods()
              .forEach((clientAuthenticationMethod) -> clientAuthenticationMethods
                      .add(clientAuthenticationMethod.getValue()));

      List<String> authorizationGrantTypes = new ArrayList<>(
              registeredClient.getAuthorizationGrantTypes().size());
      registeredClient.getAuthorizationGrantTypes()
              .forEach((authorizationGrantType) -> authorizationGrantTypes.add(authorizationGrantType.getValue()));

      return Arrays.asList(new SqlParameterValue(Types.VARCHAR, registeredClient.getId()),
              new SqlParameterValue(Types.VARCHAR, registeredClient.getClientId()),
              new SqlParameterValue(Types.TIMESTAMP, clientIdIssuedAt),
              new SqlParameterValue(Types.VARCHAR, registeredClient.getClientSecret()),
              new SqlParameterValue(Types.TIMESTAMP, clientSecretExpiresAt),
              new SqlParameterValue(Types.VARCHAR, registeredClient.getClientName()),
              new SqlParameterValue(Types.VARCHAR,
                      StringUtils.collectionToCommaDelimitedString(clientAuthenticationMethods)),
              new SqlParameterValue(Types.VARCHAR,
                      StringUtils.collectionToCommaDelimitedString(authorizationGrantTypes)),
              new SqlParameterValue(Types.VARCHAR,
                      StringUtils.collectionToCommaDelimitedString(registeredClient.getRedirectUris())),
              new SqlParameterValue(Types.VARCHAR,
                      StringUtils.collectionToCommaDelimitedString(registeredClient.getPostLogoutRedirectUris())),
              new SqlParameterValue(Types.VARCHAR,
                      StringUtils.collectionToCommaDelimitedString(registeredClient.getScopes())),
              new SqlParameterValue(Types.VARCHAR, writeMap(registeredClient.getClientSettings().getSettings())),
              new SqlParameterValue(Types.VARCHAR, writeMap(registeredClient.getTokenSettings().getSettings())));
    }

    private String writeMap(Map<String, Object> data) {
      try {
        return writeValueAsString(data);
      }
      catch (Exception ex) {
        throw new IllegalArgumentException(ex.getMessage(), ex);
      }
    }

    abstract String writeValueAsString(Map<String, Object> data) throws Exception;

  }

  /**
   * Nested class used to get a common default instance of {@link JsonMapper}. It is in
   * a nested class to protect from getting {@link NoClassDefFoundError} when Jackson 3
   * is not on the classpath.
   */
  private static final class Jackson3 {

    private static JsonMapper createJsonMapper() {
      List<JacksonModule> modules = SecurityJacksonModules.getModules(Jackson3.class.getClassLoader());
      return JsonMapper.builder().addModules(modules).build();
    }

  }

  static class JdbcRegisteredClientRepositoryRuntimeHintsRegistrar implements RuntimeHintsRegistrar {

    @Override
    public void registerHints(RuntimeHints hints, @Nullable ClassLoader classLoader) {
      hints.resources()
              .registerResource(new ClassPathResource(
                      "infra/security/oauth2/server/authorization/client/oauth2-registered-client-schema.sql"));
    }

  }

}
