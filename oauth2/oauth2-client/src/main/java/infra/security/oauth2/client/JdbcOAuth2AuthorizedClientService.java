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

package infra.security.oauth2.client;

import org.jspecify.annotations.Nullable;
import infra.dao.DataRetrievalFailureException;
import infra.jdbc.core.ArgumentPreparedStatementSetter;
import infra.jdbc.core.JdbcOperations;
import infra.jdbc.core.PreparedStatementSetter;
import infra.jdbc.core.RowMapper;
import infra.jdbc.core.SqlParameterValue;
import infra.jdbc.support.lob.DefaultLobHandler;
import infra.jdbc.support.lob.LobCreator;
import infra.jdbc.support.lob.LobHandler;
import infra.util.Assert;
import infra.util.CollectionUtils;
import infra.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

import infra.security.core.Authentication;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2RefreshToken;

/**
 * A JDBC implementation of an {@link OAuth2AuthorizedClientService} that uses a
 * {@link JdbcOperations} for {@link OAuth2AuthorizedClient} persistence.
 *
 * <p>
 * <b>NOTE:</b> This {@code OAuth2AuthorizedClientService} depends on the table definition
 * described in
 * "classpath:infra/security/oauth2/client/oauth2-client-schema.sql" and
 * therefore MUST be defined in the database schema.
 *
 * @author Joe Grandja
 * @author Stav Shamir
 * @author Craig Andrews
 * @see OAuth2AuthorizedClientService
 * @see OAuth2AuthorizedClient
 * @see JdbcOperations
 * @see RowMapper
 */
public class JdbcOAuth2AuthorizedClientService implements OAuth2AuthorizedClientService {

  // @formatter:off
	private static final String COLUMN_NAMES = "client_registration_id, "
			+ "principal_name, "
			+ "access_token_type, "
			+ "access_token_value, "
			+ "access_token_issued_at, "
			+ "access_token_expires_at, "
			+ "access_token_scopes, "
			+ "refresh_token_value, "
			+ "refresh_token_issued_at";
	// @formatter:on

  private static final String TABLE_NAME = "oauth2_authorized_client";

  private static final String PK_FILTER = "client_registration_id = ? AND principal_name = ?";

  // @formatter:off
	private static final String LOAD_AUTHORIZED_CLIENT_SQL = "SELECT " + COLUMN_NAMES
			+ " FROM " + TABLE_NAME
			+ " WHERE " + PK_FILTER;
	// @formatter:on

  // @formatter:off
	private static final String SAVE_AUTHORIZED_CLIENT_SQL = "INSERT INTO " + TABLE_NAME
			+ " (" + COLUMN_NAMES + ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
	// @formatter:on

  private static final String REMOVE_AUTHORIZED_CLIENT_SQL = "DELETE FROM " + TABLE_NAME + " WHERE " + PK_FILTER;

  // @formatter:off
	private static final String UPDATE_AUTHORIZED_CLIENT_SQL = "UPDATE " + TABLE_NAME
			+ " SET access_token_type = ?, access_token_value = ?, access_token_issued_at = ?,"
			+ " access_token_expires_at = ?, access_token_scopes = ?,"
			+ " refresh_token_value = ?, refresh_token_issued_at = ?"
			+ " WHERE " + PK_FILTER;
	// @formatter:on

  protected final JdbcOperations jdbcOperations;

  protected RowMapper<OAuth2AuthorizedClient> authorizedClientRowMapper;

  protected Function<OAuth2AuthorizedClientHolder, List<SqlParameterValue>> authorizedClientParametersMapper;

  protected final LobHandler lobHandler;

  /**
   * Constructs a {@code JdbcOAuth2AuthorizedClientService} using the provided
   * parameters.
   *
   * @param jdbcOperations the JDBC operations
   * @param clientRegistrationRepository the repository of client registrations
   */
  public JdbcOAuth2AuthorizedClientService(JdbcOperations jdbcOperations,
          ClientRegistrationRepository clientRegistrationRepository) {
    this(jdbcOperations, clientRegistrationRepository, new DefaultLobHandler());
  }

  /**
   * Constructs a {@code JdbcOAuth2AuthorizedClientService} using the provided
   * parameters.
   *
   * @param jdbcOperations the JDBC operations
   * @param clientRegistrationRepository the repository of client registrations
   * @param lobHandler the handler for large binary fields and large text fields
   */
  public JdbcOAuth2AuthorizedClientService(JdbcOperations jdbcOperations,
          ClientRegistrationRepository clientRegistrationRepository, LobHandler lobHandler) {
    Assert.notNull(jdbcOperations, "jdbcOperations is required");
    Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
    Assert.notNull(lobHandler, "lobHandler is required");
    this.jdbcOperations = jdbcOperations;
    this.lobHandler = lobHandler;
    OAuth2AuthorizedClientRowMapper authorizedClientRowMapper = new OAuth2AuthorizedClientRowMapper(
            clientRegistrationRepository);
    authorizedClientRowMapper.setLobHandler(lobHandler);
    this.authorizedClientRowMapper = authorizedClientRowMapper;
    this.authorizedClientParametersMapper = new OAuth2AuthorizedClientParametersMapper();
  }

  @Override
  @SuppressWarnings("unchecked")
  public <T extends OAuth2AuthorizedClient> @Nullable T loadAuthorizedClient(String clientRegistrationId,
          String principalName) {
    Assert.hasText(clientRegistrationId, "clientRegistrationId cannot be empty");
    Assert.hasText(principalName, "principalName cannot be empty");
    SqlParameterValue[] parameters = new SqlParameterValue[] {
            new SqlParameterValue(Types.VARCHAR, clientRegistrationId),
            new SqlParameterValue(Types.VARCHAR, principalName) };
    PreparedStatementSetter pss = new ArgumentPreparedStatementSetter(parameters);
    List<OAuth2AuthorizedClient> result = this.jdbcOperations.query(LOAD_AUTHORIZED_CLIENT_SQL, pss,
            this.authorizedClientRowMapper);
    return !result.isEmpty() ? (T) result.get(0) : null;
  }

  @Override
  public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal) {
    Assert.notNull(authorizedClient, "authorizedClient is required");
    Assert.notNull(principal, "principal is required");
    int rows = updateAuthorizedClient(authorizedClient, principal);
    if (rows == 0) {
      insertAuthorizedClient(authorizedClient, principal);
    }
  }

  private int updateAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal) {
    List<SqlParameterValue> parameters = this.authorizedClientParametersMapper
            .apply(new OAuth2AuthorizedClientHolder(authorizedClient, principal));
    SqlParameterValue clientRegistrationIdParameter = parameters.remove(0);
    SqlParameterValue principalNameParameter = parameters.remove(0);
    parameters.add(clientRegistrationIdParameter);
    parameters.add(principalNameParameter);
    try (LobCreator lobCreator = this.lobHandler.getLobCreator()) {
      PreparedStatementSetter pss = new LobCreatorArgumentPreparedStatementSetter(lobCreator,
              parameters.toArray());
      return this.jdbcOperations.update(UPDATE_AUTHORIZED_CLIENT_SQL, pss);
    }
  }

  private void insertAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal) {
    List<SqlParameterValue> parameters = this.authorizedClientParametersMapper
            .apply(new OAuth2AuthorizedClientHolder(authorizedClient, principal));
    try (LobCreator lobCreator = this.lobHandler.getLobCreator()) {
      PreparedStatementSetter pss = new LobCreatorArgumentPreparedStatementSetter(lobCreator,
              parameters.toArray());
      this.jdbcOperations.update(SAVE_AUTHORIZED_CLIENT_SQL, pss);
    }
  }

  @Override
  public void removeAuthorizedClient(String clientRegistrationId, String principalName) {
    Assert.hasText(clientRegistrationId, "clientRegistrationId cannot be empty");
    Assert.hasText(principalName, "principalName cannot be empty");
    SqlParameterValue[] parameters = new SqlParameterValue[] {
            new SqlParameterValue(Types.VARCHAR, clientRegistrationId),
            new SqlParameterValue(Types.VARCHAR, principalName) };
    PreparedStatementSetter pss = new ArgumentPreparedStatementSetter(parameters);
    this.jdbcOperations.update(REMOVE_AUTHORIZED_CLIENT_SQL, pss);
  }

  /**
   * Sets the {@link RowMapper} used for mapping the current row in
   * {@code java.sql.ResultSet} to {@link OAuth2AuthorizedClient}. The default is
   * {@link OAuth2AuthorizedClientRowMapper}.
   *
   * @param authorizedClientRowMapper the {@link RowMapper} used for mapping the current
   * row in {@code java.sql.ResultSet} to {@link OAuth2AuthorizedClient}
   */
  public final void setAuthorizedClientRowMapper(RowMapper<OAuth2AuthorizedClient> authorizedClientRowMapper) {
    Assert.notNull(authorizedClientRowMapper, "authorizedClientRowMapper is required");
    this.authorizedClientRowMapper = authorizedClientRowMapper;
  }

  /**
   * Sets the {@code Function} used for mapping {@link OAuth2AuthorizedClientHolder} to
   * a {@code List} of {@link SqlParameterValue}. The default is
   * {@link OAuth2AuthorizedClientParametersMapper}.
   *
   * @param authorizedClientParametersMapper the {@code Function} used for mapping
   * {@link OAuth2AuthorizedClientHolder} to a {@code List} of {@link SqlParameterValue}
   */
  public final void setAuthorizedClientParametersMapper(
          Function<OAuth2AuthorizedClientHolder, List<SqlParameterValue>> authorizedClientParametersMapper) {
    Assert.notNull(authorizedClientParametersMapper, "authorizedClientParametersMapper is required");
    this.authorizedClientParametersMapper = authorizedClientParametersMapper;
  }

  /**
   * The default {@link RowMapper} that maps the current row in
   * {@code java.sql.ResultSet} to {@link OAuth2AuthorizedClient}.
   */
  public static class OAuth2AuthorizedClientRowMapper implements RowMapper<OAuth2AuthorizedClient> {

    protected final ClientRegistrationRepository clientRegistrationRepository;

    protected LobHandler lobHandler = new DefaultLobHandler();

    public OAuth2AuthorizedClientRowMapper(ClientRegistrationRepository clientRegistrationRepository) {
      Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
      this.clientRegistrationRepository = clientRegistrationRepository;
    }

    public final void setLobHandler(LobHandler lobHandler) {
      Assert.notNull(lobHandler, "lobHandler is required");
      this.lobHandler = lobHandler;
    }

    @Override
    public OAuth2AuthorizedClient mapRow(ResultSet rs, int rowNum) throws SQLException {
      String clientRegistrationId = rs.getString("client_registration_id");
      ClientRegistration clientRegistration = this.clientRegistrationRepository
              .findByRegistrationId(clientRegistrationId);
      if (clientRegistration == null) {
        throw new DataRetrievalFailureException(
                "The ClientRegistration with id '" + clientRegistrationId + "' exists in the data source, "
                        + "however, it was not found in the ClientRegistrationRepository.");
      }
      OAuth2AccessToken.TokenType tokenType = null;
      if (OAuth2AccessToken.TokenType.BEARER.getValue().equalsIgnoreCase(rs.getString("access_token_type"))) {
        tokenType = OAuth2AccessToken.TokenType.BEARER;
      }
      OAuth2AccessToken.TokenType tokenTypeToUse = (tokenType != null) ? tokenType
              : OAuth2AccessToken.TokenType.BEARER;
      String tokenValue = new String(this.lobHandler.getBlobAsBytes(rs, "access_token_value"),
              StandardCharsets.UTF_8);
      Timestamp issuedAtTs = rs.getTimestamp("access_token_issued_at");
      Timestamp expiresAtTs = rs.getTimestamp("access_token_expires_at");
      Instant issuedAt = (issuedAtTs != null) ? issuedAtTs.toInstant() : null;
      Instant expiresAt = (expiresAtTs != null) ? expiresAtTs.toInstant() : null;
      Set<String> scopes = Collections.emptySet();
      String accessTokenScopes = rs.getString("access_token_scopes");
      if (accessTokenScopes != null) {
        scopes = StringUtils.commaDelimitedListToSet(accessTokenScopes);
      }
      OAuth2AccessToken accessToken = new OAuth2AccessToken(tokenTypeToUse, tokenValue, issuedAt, expiresAt,
              scopes);
      OAuth2RefreshToken refreshToken = null;
      byte[] refreshTokenValue = this.lobHandler.getBlobAsBytes(rs, "refresh_token_value");
      if (refreshTokenValue != null) {
        tokenValue = new String(refreshTokenValue, StandardCharsets.UTF_8);
        issuedAt = null;
        Timestamp refreshTokenIssuedAt = rs.getTimestamp("refresh_token_issued_at");
        if (refreshTokenIssuedAt != null) {
          issuedAt = refreshTokenIssuedAt.toInstant();
        }
        refreshToken = new OAuth2RefreshToken(tokenValue, issuedAt);
      }
      String principalName = rs.getString("principal_name");
      return new OAuth2AuthorizedClient(clientRegistration, principalName, accessToken, refreshToken);
    }

  }

  /**
   * The default {@code Function} that maps {@link OAuth2AuthorizedClientHolder} to a
   * {@code List} of {@link SqlParameterValue}.
   */
  public static class OAuth2AuthorizedClientParametersMapper
          implements Function<OAuth2AuthorizedClientHolder, List<SqlParameterValue>> {

    @Override
    public List<SqlParameterValue> apply(OAuth2AuthorizedClientHolder authorizedClientHolder) {
      OAuth2AuthorizedClient authorizedClient = authorizedClientHolder.getAuthorizedClient();
      Authentication principal = authorizedClientHolder.getPrincipal();
      ClientRegistration clientRegistration = authorizedClient.getClientRegistration();
      OAuth2AccessToken accessToken = authorizedClient.getAccessToken();
      OAuth2RefreshToken refreshToken = authorizedClient.getRefreshToken();
      List<SqlParameterValue> parameters = new ArrayList<>();
      parameters.add(new SqlParameterValue(Types.VARCHAR, clientRegistration.getRegistrationId()));
      parameters.add(new SqlParameterValue(Types.VARCHAR, principal.getName()));
      parameters.add(new SqlParameterValue(Types.VARCHAR, accessToken.getTokenType().getValue()));
      parameters
              .add(new SqlParameterValue(Types.BLOB, accessToken.getTokenValue().getBytes(StandardCharsets.UTF_8)));
      Instant accessTokenIssuedAt = accessToken.getIssuedAt();
      Instant accessTokenExpiresAt = accessToken.getExpiresAt();
      parameters.add(new SqlParameterValue(Types.TIMESTAMP,
              (accessTokenIssuedAt != null) ? Timestamp.from(accessTokenIssuedAt) : null));
      parameters.add(new SqlParameterValue(Types.TIMESTAMP,
              (accessTokenExpiresAt != null) ? Timestamp.from(accessTokenExpiresAt) : null));
      String accessTokenScopes = null;
      if (CollectionUtils.isNotEmpty(accessToken.getScopes())) {
        accessTokenScopes = StringUtils.collectionToDelimitedString(accessToken.getScopes(), ",");
      }
      parameters.add(new SqlParameterValue(Types.VARCHAR, accessTokenScopes));
      byte[] refreshTokenValue = null;
      Timestamp refreshTokenIssuedAt = null;
      if (refreshToken != null) {
        refreshTokenValue = refreshToken.getTokenValue().getBytes(StandardCharsets.UTF_8);
        if (refreshToken.getIssuedAt() != null) {
          refreshTokenIssuedAt = Timestamp.from(refreshToken.getIssuedAt());
        }
      }
      parameters.add(new SqlParameterValue(Types.BLOB, refreshTokenValue));
      parameters.add(new SqlParameterValue(Types.TIMESTAMP, refreshTokenIssuedAt));
      return parameters;
    }

  }

  /**
   * A holder for an {@link OAuth2AuthorizedClient} and End-User {@link Authentication}
   * (Resource Owner).
   */
  public static final class OAuth2AuthorizedClientHolder {

    private final OAuth2AuthorizedClient authorizedClient;

    private final Authentication principal;

    /**
     * Constructs an {@code OAuth2AuthorizedClientHolder} using the provided
     * parameters.
     *
     * @param authorizedClient the authorized client
     * @param principal the End-User {@link Authentication} (Resource Owner)
     */
    public OAuth2AuthorizedClientHolder(OAuth2AuthorizedClient authorizedClient, Authentication principal) {
      Assert.notNull(authorizedClient, "authorizedClient is required");
      Assert.notNull(principal, "principal is required");
      this.authorizedClient = authorizedClient;
      this.principal = principal;
    }

    /**
     * Returns the {@link OAuth2AuthorizedClient}.
     *
     * @return the {@link OAuth2AuthorizedClient}
     */
    public OAuth2AuthorizedClient getAuthorizedClient() {
      return this.authorizedClient;
    }

    /**
     * Returns the End-User {@link Authentication} (Resource Owner).
     *
     * @return the End-User {@link Authentication} (Resource Owner)
     */
    public Authentication getPrincipal() {
      return this.principal;
    }

  }

  private static final class LobCreatorArgumentPreparedStatementSetter extends ArgumentPreparedStatementSetter {

    protected final LobCreator lobCreator;

    private LobCreatorArgumentPreparedStatementSetter(LobCreator lobCreator, Object[] args) {
      super(args);
      this.lobCreator = lobCreator;
    }

    @Override
    protected void doSetValue(PreparedStatement ps, int parameterPosition, @Nullable Object argValue)
            throws SQLException {
      if (argValue instanceof SqlParameterValue paramValue) {
        if (paramValue.getSqlType() == Types.BLOB) {
          if (paramValue.getValue() != null) {
            Assert.isInstanceOf(byte[].class, paramValue.getValue(),
                    "Value of blob parameter must be byte[]");
          }
          byte[] valueBytes = (byte[]) paramValue.getValue();
          this.lobCreator.setBlobAsBytes(ps, parameterPosition, valueBytes);
          return;
        }
      }
      super.doSetValue(ps, parameterPosition, argValue);
    }

  }

}
